#!/usr/bin/env bash
# Tests the LXC UI OS plugin's script and hook without a stick, a machine or
# the network: the secrets hook, the draft and stick rules, pinning a host
# key from a stand-in CIDATA folder, and lxcos run's allowlist. The paths
# that need OpenSSH 10.6 and a disk were tested by hand (plugin README).
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
plugin="${here}/plugins/lxc-ui-os"
lxcos="${plugin}/bin/lxcos"
guard="${plugin}/hooks/guard-secrets"
t="$(mktemp -d)"
trap 'rm -rf "${t}"' EXIT
fails=0

expect() { # CODE DESC CMD...
	local want="$1" desc="$2" got=0
	shift 2
	"$@" >"${t}/out" 2>&1 || got=$?
	if [[ "${got}" == "${want}" ]]; then
		echo "  ok    ${desc}"
	else
		echo "  FAIL  ${desc} (wanted exit ${want}, got ${got})"
		sed 's/^/        /' "${t}/out"
		fails=$((fails + 1))
	fi
}
hook() { printf '%s' "$1" | bash "${guard}"; }

# The hook.
mkdir -p "${t}/stick"
touch "${t}/stick/user-data.example"
expect 2 "hook: Read of user-data on /Volumes/CIDATA" hook '{"tool_name":"Read","tool_input":{"file_path":"/Volumes/CIDATA/user-data"}}'
expect 2 "hook: Read of user-data beside user-data.example" hook "{\"tool_name\":\"Read\",\"tool_input\":{\"file_path\":\"${t}/stick/user-data\"}}"
expect 2 "hook: Read of user-data at a Windows drive root" hook '{"tool_name":"Read","tool_input":{"file_path":"E:\\user-data"}}'
expect 2 "hook: Grep on a CIDATA mount" hook '{"tool_name":"Grep","tool_input":{"pattern":"tok","path":"/media/u/CIDATA/user-data"}}'
expect 2 "hook: cat in Bash" hook '{"tool_name":"Bash","tool_input":{"command":"cat /Volumes/CIDATA/user-data"}}'
expect 2 "hook: cat in Git Bash on a drive root" hook '{"tool_name":"Bash","tool_input":{"command":"cat /e/user-data"}}'
expect 0 "hook: lxcos check of the stick" hook '{"tool_name":"Bash","tool_input":{"command":"lxcos check /Volumes/CIDATA/user-data --cloudflare"}}'
expect 0 "hook: writing a draft" hook '{"tool_name":"Write","tool_input":{"file_path":"/home/u/.lxcui-os/machines/lab01/user-data","content":"x"}}'
expect 0 "hook: a draft on Windows" hook '{"tool_name":"Write","tool_input":{"file_path":"C:\\Users\\u\\.lxcui-os\\machines\\lab01\\user-data","content":"x"}}'
expect 0 "hook: some other user-data" hook '{"tool_name":"Read","tool_input":{"file_path":"/srv/cloud/user-data"}}'
expect 0 "hook: anything else" hook '{"tool_name":"Bash","tool_input":{"command":"ls"}}'

# lxcos, with a home of its own and a stand-in stick.
export HOME="${t}/home" LXCUI_OS_TEST_CIDATA="${t}/stick"
mkdir -p "${HOME}"
expect 0 "help" bash "${lxcos}" help
expect 1 "an unknown command" bash "${lxcos}" nope
expect 1 "a machine name that is not one label" bash "${lxcos}" draft 'Lab_01'
draft="$(bash "${lxcos}" draft lab01)"
cat >"${draft}" <<'EOF'
#cloud-config
lxcui:
  console:
    hostname: lxc.example.com
    admin_email: ops@example.com
    cloudflare_token: prompt
  hostname: lab01
  admin:
    user: ops
    ssh_authorized_keys:
      - "ssh-mldsa44-ed25519 AAAA ops@laptop"
  tailscale:
    auth_key: prompt
  luks_passphrase: prompt
EOF
expect 0 "stick copies a draft whose secrets are all prompt" bash "${lxcos}" stick lab01
expect 0 "the stick holds the draft" cmp -s "${draft}" "${t}/stick/user-data"
sed 's/cloudflare_token: prompt/cloudflare_token: "abcdefghijklmnopqrstuvwxyz0123456789"/' "${draft}" >"${t}/stick/user-data"
expect 1 "stick refuses to overwrite a stick that holds secrets" bash "${lxcos}" stick lab01
cp "${t}/stick/user-data" "${draft}"
expect 1 "stick refuses a draft that holds a secret" bash "${lxcos}" stick lab01
expect 1 "secrets refuses to run without a terminal" setsid bash "${lxcos}" secrets </dev/null

# Pinning: the user-data the installer leaves (secrets removed, indented by two).
cat >"${t}/stick/user-data" <<'EOF'
#cloud-config
# Secrets were removed by lxcui-install after they were sealed on the installed system.
lxcui:
  console:
    hostname: lxc.example.com
    admin_email: ops@example.com
  hostname: lab01
  admin:
    user: ops
    ssh_authorized_keys:
      - ssh-mldsa44-ed25519 AAAA ops@laptop
EOF
expect 1 "pin without a host key on the stick" bash "${lxcos}" pin lab01
echo "ssh-mldsa44-ed25519 AAAAHOSTKEY lab01" >"${t}/stick/ssh-host-key.pub"
expect 1 "pin refuses a stick that installed another machine" bash "${lxcos}" pin lab02
expect 0 "pin" bash "${lxcos}" pin lab01
expect 0 "the host key is pinned under its alias" grep -qx 'lxcui-lab01 ssh-mldsa44-ed25519 AAAAHOSTKEY' "${HOME}/.lxcui-os/known_hosts"
expect 0 "the machine's entry has its user and strict checking" grep -q $'^\tUser ops$' "${HOME}/.lxcui-os/ssh_config"
expect 0 "and strict host key checking" grep -q $'^\tStrictHostKeyChecking yes$' "${HOME}/.lxcui-os/ssh_config"
expect 0 "pin again keeps one entry" bash "${lxcos}" pin lab01
expect 0 "one Host block" test "$(grep -c '^Host lab01$' "${HOME}/.lxcui-os/ssh_config")" -eq 1
expect 0 "one known_hosts line" test "$(grep -c '^lxcui-lab01 ' "${HOME}/.lxcui-os/known_hosts")" -eq 1
echo "ssh-ed25519 AAAACLASSICAL lab01" >"${t}/stick/ssh-host-key.pub"
expect 1 "pin refuses a classical host key" bash "${lxcos}" pin lab01

# run: only the admin programs, never lxc-uictl upgrade.
expect 1 "run refuses another program" bash "${lxcos}" run lab01 rm -rf /
expect 1 "run refuses lxc-uictl upgrade" bash "${lxcos}" run lab01 lxc-uictl upgrade
expect 1 "run refuses a machine it does not know" bash "${lxcos}" run lab09 lxc-uictl status

((fails == 0)) || {
	echo "plugin: ${fails} case(s) failed"
	exit 1
}
echo "plugin: every case passed"
