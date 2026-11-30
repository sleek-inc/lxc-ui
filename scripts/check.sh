#!/usr/bin/env bash
#
# The rules the build enforces, in one place. CI runs this; so can you.
#
#   1. go.sum is empty: no third-party module.
#   2. Nothing imports os/exec: no code path can run a command or a shell.
#   3. Every imported package is the standard library or this module.
#   4. Nothing the web app is built from opens a TCP listener.
#   5. The code is gofmt-clean.
set -euo pipefail
cd "$(dirname "$0")/.."
module="$(sed -n 's/^module //p' go.mod)"
fail=0
bad() {
	echo "FAIL  $*" >&2
	fail=1
}

if [[ -s go.sum ]]; then
	bad "go.sum is not empty"
fi

if hits="$(grep -rn --include='*.go' -E '^[[:space:]]*(import[[:space:]]+)?([A-Za-z_.]+[[:space:]]+)?"os/exec"' . 2>/dev/null)"; then
	bad "os/exec is imported:"$'\n'"${hits}"
fi

third="$(go list -deps -test ./... | grep -E '^[^/]+\.[^/]+/' | grep -v -E "^${module}(/|\$| )" | sed 's/ .*//' | sort -u || true)"
if [[ -n "${third}" ]]; then
	bad "third-party packages are imported:"$'\n'"${third}"
fi

# The web app: its own packages, without tests.
dirs="$(go list -deps -f '{{if not .Standard}}{{.Dir}}{{end}}' ./cmd/lxc-ui)"
while IFS= read -r dir; do
	[[ -n "${dir}" ]] || continue
	for file in "${dir}"/*.go; do
		case "${file}" in *_test.go) continue ;; esac
		if hits="$(grep -n -E 'Listen(TCP|AndServe|AndServeTLS)?\([^)]*"tcp|ListenAndServe|ListenTCP|net\.ListenPacket' "${file}")"; then
			bad "${file#"${PWD}/"} can open a network listener:"$'\n'"${hits}"
		fi
	done
done <<<"${dirs}"
if go list -deps ./cmd/lxc-ui | grep -q -E 'incusfake|identitytest'; then
	bad "the web app links test-only packages"
fi

unformatted="$(gofmt -l cmd internal tests)"
if [[ -n "${unformatted}" ]]; then
	bad "gofmt: ${unformatted}"
fi

if ((fail)); then
	exit 1
fi
echo "ok    go.sum empty, no os/exec, standard library only, no TCP listener in lxc-ui, gofmt clean"
