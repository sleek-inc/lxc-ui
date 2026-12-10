#!/usr/bin/env bash
#
# Builds the release site that GitHub Pages serves, from the GitHub releases
# themselves. Used by .github/workflows/pages.yml; needs gh and go.
#
#   scripts/pages.sh OUTDIR
#
# The site holds the newest signed releases (v0.3.0 onward; older ones carry
# no signatures and are left out), a file naming the newest, that release's
# installer, the public release keys, and, once the offline root exists, the
# root's public keys and the keyring it signed (keyring/). Every release is
# verified with the
# keys built into lxc-uictl before it goes on the site. The layout is
# documented in docs/release-interface.md.
set -euo pipefail
cd "$(dirname "$0")/.."

out="${1:?usage: scripts/pages.sh OUTDIR}"
repo="${GITHUB_REPOSITORY:-sleek-inc/lxc-ui}"
keep="${LXCUI_PAGES_KEEP:-10}"
tool="$(mktemp -d)/releasetool"
go build -o "${tool}" ./internal/release/releasetool

rm -rf "${out}"
mkdir -p "${out}/releases" "${out}/keys"
latest="" n=0
while IFS= read -r tag; do
	[[ "${tag}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || continue
	if ! gh release view "${tag}" --repo "${repo}" --json assets --jq '.assets[].name' | grep -qx 'SHA256SUMS.mldsa87.sig'; then
		echo "skip  ${tag}: not signed"
		continue
	fi
	gh release download "${tag}" --repo "${repo}" --dir "${out}/releases/${tag}"
	"${tool}" verify "${tag}" "${out}/releases/${tag}"
	latest="${latest:-${tag}}"
	n=$((n + 1))
	if ((n >= keep)); then
		break
	fi
done < <(gh release list --repo "${repo}" --limit 200 --exclude-drafts --exclude-pre-releases --json tagName --jq '.[].tagName' | sort -V -r)

if [[ -z "${latest}" ]]; then
	echo "no signed release to publish" >&2
	exit 1
fi
printf '%s\n' "${latest}" >"${out}/latest"
cp "${out}/releases/${latest}/install.sh" "${out}/install.sh"
cp internal/release/keys/release-mldsa87.pub internal/release/keys/release-ed25519.pub "${out}/keys/"
# The keyring on main is the newest the root has signed. System tools (the
# LXC UI distro's lxcui-keyring) fetch it from here and check both root
# signatures themselves; this copy is not trusted for anything.
if [[ -f internal/release/keys/KEYRING ]]; then
	mkdir -p "${out}/keyring"
	cp internal/release/keys/KEYRING internal/release/keys/KEYRING.slhdsa.sig internal/release/keys/KEYRING.ed25519.sig "${out}/keyring/"
	cp internal/release/keys/root-slhdsa-sha2-256s.pub internal/release/keys/root-ed25519.pub "${out}/keys/"
fi
touch "${out}/.nojekyll"
cat >"${out}/index.html" <<HTML
<!doctype html>
<meta charset="utf-8">
<title>lxc-ui releases</title>
<h1>lxc-ui releases</h1>
<p>The official LXC UI website, with the docs, is <a href="https://lxc-ui.sleek-inc.app">lxc-ui.sleek-inc.app</a>. This site only serves the signed release files.</p>
<p>Latest: <a href="releases/${latest}/">${latest}</a>.
Install with <code>curl -fsSL https://sleek-inc.github.io/lxc-ui/releases/${latest}/install.sh | sudo bash</code>.</p>
<p>Signed releases on this site: $(cd "${out}/releases" && find . -mindepth 1 -maxdepth 1 -type d -printf '%f\n' | sort -V -r | sed 's|.*|<a href="releases/&/SHA256SUMS">&</a>|' | paste -sd ' ' -).</p>
<p>Every SHA256SUMS is signed with ML-DSA-87 and Ed25519; see
<a href="https://github.com/${repo}/blob/main/docs/release-interface.md">docs/release-interface.md</a>.</p>
HTML
echo "site for ${n} release(s), latest ${latest}, in ${out}"
