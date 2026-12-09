#!/usr/bin/env bash
#
# Builds one release into dist/: both binaries for amd64 and arm64, the kit
# archive, a copy of install.sh, and SHA256SUMS, the release manifest.
#
#   scripts/release.sh v0.5.0
#
# SHA256SUMS lists every asset and also every file inside the kit archive,
# so `lxc-uictl verify` can compare installed files one by one. Its line
# "<sha256 of 'vX.Y.Z\n'>  release" ties it to the tag. The release workflow
# then signs it (internal/release/releasetool); this script does not.
set -euo pipefail
cd "$(dirname "$0")/.."

tag="${1:-}"
if [[ ! "${tag}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
	echo "usage: scripts/release.sh vX.Y.Z" >&2
	exit 2
fi
pinned="$(sed -n 's/^LXCUI_TAG="\(.*\)"$/\1/p' install.sh)"
if [[ "${pinned}" != "${tag}" ]]; then
	echo "install.sh is pinned to ${pinned}, not ${tag}. Change LXCUI_TAG (and the README) first." >&2
	exit 1
fi
if [[ -s go.sum ]]; then
	echo "go.sum is not empty: the module has grown a dependency" >&2
	exit 1
fi

rm -rf dist
mkdir dist
for arch in amd64 arm64; do
	for cmd in lxc-ui lxc-uictl; do
		CGO_ENABLED=0 GOOS=linux GOARCH="${arch}" go build -trimpath -buildvcs=false \
			-ldflags "-s -w -buildid= -X main.version=${tag}" \
			-o "dist/${cmd}_linux_${arch}" "./cmd/${cmd}"
	done
done

# A reproducible archive: fixed order, owner, time and permissions. Without
# --mode the archive would carry whatever the builder's umask left behind.
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime='2020-01-01 00:00:00Z' --format=gnu \
	--mode='u=rwX,go=rX' \
	-cf - kit deploy | gzip -n -9 >dist/lxc-ui-kit.tar.gz
cp install.sh dist/install.sh

{
	(cd dist && sha256sum lxc-ui_linux_amd64 lxc-ui_linux_arm64 lxc-uictl_linux_amd64 lxc-uictl_linux_arm64 lxc-ui-kit.tar.gz install.sh)
	find kit deploy -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum
	printf '%s\n' "${tag}" | sha256sum | sed 's/-$/release/'
} >dist/SHA256SUMS

echo "release ${tag} is in dist/:"
cat dist/SHA256SUMS
