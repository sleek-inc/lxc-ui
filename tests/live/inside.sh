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
# Unless LXCUI_LIVE_PUBLISHED=1, the release files come from the local build
# instead of the release site, signed by run.sh with a throwaway key that the
# installer is told to trust. verify_release, the signature and SHA-256
# check, is the real one either way.
if [[ "${LXCUI_LIVE_PUBLISHED:-}" != 1 ]]; then
	RELEASE_MLDSA87_PUB="$(base64 -w0 /keys/release-mldsa87.pub)"
	RELEASE_ED25519_PUB="$(base64 -w0 /keys/release-ed25519.pub)"
	download_release() {
		WORK="$(mktemp -d)"
		cp /repo/dist/* "${WORK}/"
		verify_release "${WORK}" "${ARCH}" || die "release ${LXCUI_TAG} failed its signature or SHA-256 check. Nothing from it was installed."
		ok "release ${LXCUI_TAG}: manifest signed (${SIG_CHECKED} verified)"
		ok "release ${LXCUI_TAG}: SHA-256 of both binaries and every kit file matches the release manifest"
	}
fi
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
printf 'tunnel: stand-in\nprotocol: quic\npost-quantum: true\n' >/etc/cloudflared/config.yml

installer() { bash -c 'source /repo/install.sh; source /tmp/overrides.sh; trap cleanup EXIT; main' >"$1" 2>&1; }
verify() { lxc-uictl verify >"$1" 2>&1; }
# only_access_fails FILE: 18 passed, and the single failure is the Access redirect.
only_access_fails() {
	has "$1" "18 passed, 1 failed" && [[ "$(grep -c '^  FAIL  ' "$1")" -eq 1 ]] && grep -q "^  FAIL  ${ACCESS}" "$1"
}
app_pid() { systemctl show -p MainPID --value lxc-ui.service; }
# The snippets given to `bash -c` below call web, csrf and location; those
# are exported once they are defined.
as_app() { nsenter -t "$(app_pid)" -m -- setpriv --reuid lxcui --regid lxcui --clear-groups sh -c "$1"; }

section "a machine that runs systemd-resolved, as cloud images do"
# Where LLMNR is on by default, systemd-resolved listens on TCP 5355 on every
# address, and verify's first check fails until the installer switches it off.
apt-get install -y -q --no-install-recommends systemd-resolved >/tmp/resolved.log 2>&1
command systemctl enable --now systemd-resolved.service >>/tmp/resolved.log 2>&1
OWN_IP="$(hostname -I | awk '{ print $1 }')"
# llmnr_open: something accepts a TCP connection on this machine's own
# address, port 5355. (The firewall does not come into it: traffic from the
# machine to itself arrives on lo.)
llmnr_open() { timeout 3 bash -c 'exec 3<>"/dev/tcp/$1/5355"' _ "${OWN_IP}" 2>/dev/null; }
check "systemd-resolved is running" command systemctl is-active --quiet systemd-resolved.service
if llmnr_open; then
	LLMNR_WAS=open
	printf '  note  before the install, it answers LLMNR on %s:5355\n' "${OWN_IP}"
else
	LLMNR_WAS=closed
	printf '  note  this distribution ships systemd-resolved with LLMNR off: nothing on %s:5355\n' "${OWN_IP}"
fi

section "install.sh, first run ($(sed -n 's/^PRETTY_NAME="\(.*\)"$/\1/p' /etc/os-release))"
installer /tmp/first.log
st=$?
grep -E '^\[[1-7]/7\]|^  (changed|note) |stood in for|install failed|NOT complete' /tmp/first.log | cut -c1-170
if [[ "${LXCUI_LIVE_PUBLISHED:-}" == 1 ]]; then
	tag="$(sed -n 's/^LXCUI_TAG="\(.*\)"$/\1/p' /repo/install.sh)"
	arch="$(dpkg --print-architecture)"
	curl -fsSL -o /tmp/published.sums "https://sleek-inc.github.io/lxc-ui/releases/${tag}/SHA256SUMS"
	check "the installed lxc-ui is the binary the release site publishes for ${tag}" is "$(sha256sum /usr/local/bin/lxc-ui | cut -c1-64)" "$(sed -n "s/  lxc-ui_linux_${arch}\$//p" /tmp/published.sums)"
	check "the installed lxc-uictl is the published one too" is "$(sha256sum /usr/local/sbin/lxc-uictl | cut -c1-64)" "$(sed -n "s/  lxc-uictl_linux_${arch}\$//p" /tmp/published.sums)"
	check "the published manifest is the one built from this tree" cmp -s /tmp/published.sums /repo/dist/SHA256SUMS
	check "the install.sh at the pinned URL is this install.sh" bash -c 'curl -fsSL "https://raw.githubusercontent.com/sleek-inc/lxc-ui/$1/install.sh" | cmp -s - /repo/install.sh' _ "${tag}"
	lxc-uictl upgrade --check >/tmp/upgrade.log 2>&1
	check "lxc-uictl upgrade --check finds ${tag} on the release site, verifies its signatures, and has nothing to do" bash -c 'grep -q "installed  $1" /tmp/upgrade.log && grep -q "latest     $1" /tmp/upgrade.log && grep -q "matches release manifest" /tmp/upgrade.log && grep -q "already runs $1" /tmp/upgrade.log' _ "${tag}"
fi
check "systemd-resolved was told to keep LLMNR and mDNS off" bash -c 'grep -qx "LLMNR=no" "$1" && grep -qx "MulticastDNS=no" "$1"' _ /etc/systemd/resolved.conf.d/lxc-ui.conf
check "it is still running, and nothing answers LLMNR on ${OWN_IP}:5355 (before: ${LLMNR_WAS})" bash -c 'systemctl is-active --quiet systemd-resolved.service && ! timeout 3 bash -c "exec 3<>/dev/tcp/$1/5355" 2>/dev/null' _ "${OWN_IP}"
check "names still resolve" getent hosts pkg.cloudflare.com
check "all seven phases ran, in order" is "$(sed -n 's|^\[\([1-7]\)/7\].*|\1|p' /tmp/first.log | tr -d '\n')" 1234567
check "the release passed its SHA-256 check" has /tmp/first.log "matches the release manifest"
if openssl list -signature-algorithms 2>/dev/null | grep -q ML-DSA-87; then
	check "both release signatures were checked (OpenSSL $(openssl version | cut -d' ' -f2))" has /tmp/first.log "ML-DSA-87 and Ed25519 signatures verified"
else
	check "the Ed25519 signature was checked, and the installer says ML-DSA-87 was not (OpenSSL $(openssl version | cut -d' ' -f2))" has /tmp/first.log "cannot check ML-DSA-87"
fi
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

section "the console on the real engine (tokens signed by a local stand-in for Cloudflare Access)"
# The machine is told to trust the stand-in: its certificate goes into the
# trust store and the team domain resolves to 127.0.0.1. Nothing in lxc-ui
# changes; it fetches the key set and verifies tokens exactly as it would
# against Cloudflare.
TEAM="example-team.cloudflareaccess.com"
AUD="4f1c9a7e2b3d4c5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6"
echo "127.0.0.1 ${TEAM}" >>/etc/hosts
rm -rf /run/fakeaccess # a second run on the same machine must wait for this run's certificate, not find the last one's
systemd-run --quiet --unit fakeaccess /fakeaccess serve /run/fakeaccess "${TEAM}"
for _ in $(seq 1 50); do [[ -s /run/fakeaccess/ca.crt ]] && break; sleep 0.1; done
cp /run/fakeaccess/ca.crt /usr/local/share/ca-certificates/fakeaccess.crt && update-ca-certificates >/dev/null 2>&1
command systemctl stop lxc-ui.service 2>/dev/null # the next request starts it again, with the new trust store
# web EMAIL METHOD PATH [curl options…]: one request through the socket, the
# way cloudflared makes it. Prints the status; body and headers go to /tmp.
web() {
	local token
	token="$(/fakeaccess token /run/fakeaccess "${TEAM}" "${WEB_AUD:-${AUD}}" "$1")"
	curl -s -o /tmp/body -D /tmp/headers -w '%{http_code}' --max-time 150 --unix-socket /run/lxc-ui/http.sock \
		-H "Cf-Access-Jwt-Assertion: ${token}" -H "Origin: ${WEB_ORIGIN:-https://lxc.example.com}" -H "Sec-Fetch-Site: same-origin" \
		-X "$2" "${@:4}" "http://lxc.example.com$3"
}
csrf() { web "$1" GET "$2" >/dev/null && sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' /tmp/body | head -n 1; }
location() { tr -d '\r' </tmp/headers | sed -n 's/^[Ll]ocation: //p'; }
A="alice@example.com"
B="bob@example.com"
export TEAM AUD
export -f web csrf location

check "a signed-in tenant lands on their own instance list" bash -c '[[ "$(web "$1" GET /)" == 303 && "$(location)" == /p/alice/instances ]]' _ "${A}"
check "the list is served from the real project: empty, 0 of 10" bash -c '[[ "$(web "$1" GET /p/alice/instances)" == 200 ]] && grep -q "No instances in project alice" /tmp/body && grep -q "0 of 10" /tmp/body' _ "${A}"
check "limits come from the real project config" bash -c '[[ "$(web "$1" GET /p/alice/limits)" == 200 ]] && grep -q "0 MiB of 8 GiB" /tmp/body && grep -q "storage pools only" /tmp/body' _ "${A}"
check "a token for another application is refused" is "$(WEB_AUD=another-application-0123456789 web "${A}" GET /p/alice/instances)" 403
check "a signed-in person with no project is refused" is "$(web mallory@example.com GET /p/alice/instances)" 403
check "alice cannot open bob's project" is "$(web "${A}" GET /p/bob/instances)" 403
check "bob can open his own" is "$(web "${B}" GET /p/bob/instances)" 200
check "a form post without a token is refused" is "$(web "${A}" POST /p/alice/instances/new -d 'name=web-01&image=alpine/3.22&memory=536870912')" 403
tok="$(csrf "${A}" /p/alice/instances/new)"
check "a form post from another origin is refused" is "$(WEB_ORIGIN=https://evil.example web "${A}" POST /p/alice/instances/new -d "csrf=${tok}&name=web-01&image=alpine/3.22&memory=536870912")" 403
check "an image the console does not offer is refused" is "$(web "${A}" POST /p/alice/instances/new -d "csrf=${tok}&name=web-01&image=evil/1&memory=536870912")" 422
check "nothing was created by the refused posts" is "$(incus list --project alice -f csv -c n | wc -l)" 0

# Launch through the form. Whether an instance can actually start depends on
# what this test machine allows; both outcomes are checked.
code="$(web "${A}" POST /p/alice/instances/new -d "csrf=${tok}&name=web-01&image=alpine/3.22&memory=536870912")"
STARTED=0
if [[ "${code}" == 303 && "$(location)" == "/p/alice/instances/web-01?did=launch" ]]; then
	STARTED=1
	printf '  ok    launch through the form: web-01 was created from images:alpine/3.22 and started\n'
else
	printf '  note  launch through the form answered %s: %s\n' "${code}" "$(grep -o 'web-01 was not launched[^<]*' /tmp/body | head -n 1 | cut -c1-200)"
	check "the engine's own reason is shown, not an outage message" bash -c 'grep -q "lx-callout--danger" /tmp/body && ! grep -q "cannot reach the container engine" /tmp/body'
	# Carry on with an instance that exists but is not running.
	{
		echo "== lxc.log of the failed start"
		tail -n 30 /var/log/incus/alice_web-01/lxc.log 2>&1
		echo "== incus delete"
		incus delete web-01 --project alice --force 2>&1
		echo "exit $?"
		echo "== incus init"
		incus init images:alpine/3.22 web-01 --project alice -c limits.memory=512MiB -c user.lxcui.image=alpine/3.22 2>&1
		echo "exit $?"
		echo "== incus list"
		incus list --project alice -f csv -c nst 2>&1
		incus config show web-01 --project alice 2>&1 | grep -E "image|limits|idmap|status" 
	} >/tmp/fallback.log
	sed 's/^/        /' /tmp/fallback.log
fi
check "the instance shows on the list" bash -c '[[ "$(web "$1" GET /p/alice/instances)" == 200 ]] && grep -q "/p/alice/instances/web-01\">web-01</a>" /tmp/body && grep -q "1 of 10" /tmp/body' _ "${A}"
check "its Overview shows the real image, memory limit and uid range" bash -c '[[ "$(web "$1" GET /p/alice/instances/web-01)" == 200 ]] && grep -q "<dd>alpine/3.22</dd>" /tmp/body && grep -q "of 512 MiB" /tmp/body && grep -Eq "class=\"lx-copy\" type=\"button\">1[0-9]{6,}</button>" /tmp/body' _ "${A}"
printf '  note  overview answered %s: %s\n' "$(web "${A}" GET /p/alice/instances/web-01)" "$(grep -oE '<dd>[^<]*</dd>|of [0-9]+ [MG]iB|lx-copy" type="button">[^<]*|lx-callout[^>]*>[^<]*' /tmp/body | tr '\n' ' ' | cut -c1-500)"
check "its Config shows what the project policy fixed" bash -c '[[ "$(web "$1" GET /p/alice/instances/web-01/config)" == 200 ]] && grep -q "<dt>security.idmap.isolated</dt><dd>true</dd>" /tmp/body && grep -q "<dt>limits.memory</dt><dd>512MiB</dd>" /tmp/body' _ "${A}"
if ((STARTED)); then
	check "it is running, with an address on alice's own bridge" bash -c 'for _ in $(seq 1 30); do web "$1" GET /p/alice/instances/web-01 >/dev/null; grep -q "lx-status--running" /tmp/body && grep -Eq ">10\.87\.1\.[0-9]+</button>" /tmp/body && exit 0; sleep 2; done; exit 1' _ "${A}"
	check "the engine gave it its own uid range" bash -c 'b="$(incus config get web-01 volatile.idmap.base --project alice)"; [[ "${b}" -ge 1000000 ]]'
	check "root inside the instance is an unprivileged uid on the host" bash -c 'pid="$(incus info web-01 --project alice | sed -n "s/^PID: //p")"; [[ "$(awk "/^Uid:/ {print \$2}" "/proc/${pid}/status")" -ge 1000000 ]]'
	printf '  note  IPv6 on the tenant bridge: disable_ipv6=%s\n' "$(cat /proc/sys/net/ipv6/conf/lxt1/disable_ipv6 2>/dev/null || echo unknown)"
	# A second tenant's instance, to try to reach across.
	tokb="$(csrf "${B}" /p/bob/instances/new)"
	check "bob launches one too" is "$(web "${B}" POST /p/bob/instances/new -d "csrf=${tokb}&name=api-01&image=alpine/3.22&memory=536870912")" 303
	bob_ip=""
	for _ in $(seq 1 30); do
		bob_ip="$(incus list --project bob -f csv -c 4 | sed -n 's/^\(10\.87\.[0-9.]*\).*/\1/p' | head -n 1)"
		[[ -n "${bob_ip}" ]] && break
		sleep 2
	done
	alice_gw="10.87.1.1"
	check "bob's instance is on a different bridge (${bob_ip:-no address})" bash -c '[[ "$1" == 10.87.* && "$1" != 10.87.1.* ]]' _ "${bob_ip}"
	# What must work, so that the refusals below mean something: the instance
	# has a working network and its own bridge answers it. (It cannot ping
	# its gateway: the tenant ACL rejects 10.87.0.0/16 and the engine lets
	# only DHCP and DNS through to the bridge address.)
	check "alice's instance resolves its own name through its own bridge" incus exec web-01 --project alice -- nslookup web-01.incus "${alice_gw}"
	check "bob's instance resolves its own name through its own bridge" incus exec api-01 --project bob -- nslookup api-01.incus "${bob_ip%.*}.1"
	check "alice's instance cannot reach bob's instance" fails incus exec web-01 --project alice -- ping -c 2 -W 2 "${bob_ip}"
	check "alice's instance cannot reach bob's gateway" fails incus exec web-01 --project alice -- ping -c 2 -W 2 "${bob_ip%.*}.1"
	check "alice's instance cannot ask the name service on bob's bridge" fails incus exec web-01 --project alice -- timeout 8 nslookup api-01.incus "${bob_ip%.*}.1"
	host_other="$(ip -4 -o addr show scope global | awk '$2 !~ /^lxt/ { sub("/.*", "", $4); print $4; exit }')"
	check "alice's instance cannot reach this host on another of its addresses (${host_other:-none found})" bash -c '[[ -n "$1" ]] && ! incus exec web-01 --project alice -- ping -c 2 -W 2 "$1"' _ "${host_other}"
	check "bob's list does not show alice's instance" bash -c '[[ "$(web "$1" GET /p/bob/instances)" == 200 ]] && ! grep -q web-01 /tmp/body' _ "${B}"
	tok="$(csrf "${A}" /p/alice/instances/web-01)"
	check "Stop through the page" bash -c '[[ "$(web "$1" POST /p/alice/instances/web-01 -d "csrf=$2&do=stop")" == 303 ]] && [[ "$(incus list web-01 --project alice -f csv -c s)" == STOPPED ]]' _ "${A}" "${tok}"
	check "Start through the page" bash -c '[[ "$(web "$1" POST /p/alice/instances/web-01 -d "csrf=$2&do=start")" == 303 ]] && [[ "$(incus list web-01 --project alice -f csv -c s)" == RUNNING ]]' _ "${A}" "${tok}"
fi
tok="$(csrf "${A}" /p/alice/instances/web-01/snapshots)"
check "a snapshot through the page" bash -c '[[ "$(web "$1" POST /p/alice/instances/web-01/snapshots -d "csrf=$2")" == 303 ]] && incus snapshot list web-01 --project alice -f csv | grep -q "^snap0,"' _ "${A}" "${tok}"
printf '  note  snapshots: %s\n' "$(incus snapshot list web-01 --project alice -f csv 2>&1 | tr '\n' ' ' | cut -c1-300)"
check "the Snapshots tab lists it" bash -c '[[ "$(web "$1" GET /p/alice/instances/web-01/snapshots)" == 200 ]] && grep -q ">snap0</button>" /tmp/body' _ "${A}"
check "bob cannot delete alice's instance, even with his own valid form token" bash -c 't="$(csrf "$1" /p/bob/instances/new)"; [[ "$(web "$1" POST /p/alice/instances/web-01 -d "csrf=${t}&do=delete&confirm=web-01")" == 403 ]] && incus config show web-01 --project alice >/dev/null' _ "${B}"
tok="$(csrf "${A}" /p/alice/instances/web-01)"
check "delete with the wrong name typed is refused" bash -c '[[ "$(web "$1" POST /p/alice/instances/web-01 -d "csrf=$2&do=delete&confirm=web-1")" == 422 ]] && incus config show web-01 --project alice >/dev/null' _ "${A}" "${tok}"
check "delete with the name typed removes it, running or not, with its snapshot" bash -c '[[ "$(web "$1" POST /p/alice/instances/web-01 -d "csrf=$2&do=delete&confirm=web-01")" == 303 ]] && ! incus config show web-01 --project alice' _ "${A}" "${tok}"
check "Activity shows who did what" bash -c '[[ "$(web "$1" GET /p/alice/activity)" == 200 ]] && grep -q "<td>delete</td>" /tmp/body && grep -q "<td>snapshot snap0</td>" /tmp/body && grep -q "alice@example.com" /tmp/body && ! grep -q "bob@example.com" /tmp/body' _ "${A}"
check "the audit log has the same, as JSON lines owned by lxcui" bash -c 'grep -q "\"action\":\"delete\"" /var/log/lxc-ui/audit.log && [[ "$(stat -c %U:%a /var/log/lxc-ui/audit.log)" == lxcui:600 ]]'
check "and the journal has a copy the app cannot rewrite" bash -c 'journalctl -u lxc-ui.service --no-pager -o cat | grep -q "^audit {.*\"action\":\"delete\""'
incus delete api-01 --project bob --force >/dev/null 2>&1
# Put the machine back: no stand-in, no extra trust.
command systemctl stop fakeaccess.service
rm -f /usr/local/share/ca-certificates/fakeaccess.crt && update-ca-certificates --fresh >/dev/null 2>&1
grep -v " ${TEAM}\$" /etc/hosts >/tmp/hosts && cat /tmp/hosts >/etc/hosts # in place: /etc/hosts is a mount here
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
