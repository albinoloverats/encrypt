#!/bin/sh

set -eu

workspace=${GITHUB_WORKSPACE:?GITHUB_WORKSPACE must be set}
commit=${GITHUB_SHA:?GITHUB_SHA must be set}
output="${workspace}/packages/gentoo"

mkdir -p "${output}"

docker run --interactive --rm \
	--volume "${workspace}:/workspace/encrypt" \
	--volume "${output}:/out" \
	--workdir /workspace/encrypt \
	--env GITHUB_SHA="${commit}" \
	gentoo/stage3:latest sh -s <<'CONTAINER'
set -eu

version=$(cat VERSION)
source_ebuild="/workspace/encrypt/pkg/gentoo/app-crypt/encrypt/encrypt.ebuild"
versioned_ebuild="/workspace/encrypt/pkg/gentoo/app-crypt/encrypt/encrypt-${version}.ebuild"

mkdir -p /etc/portage/package.use
cat > /etc/portage/package.use/encrypt <<'EOF'
x11-libs/cairo X
media-libs/libglvnd X
media-libs/freetype harfbuzz
EOF

emerge-webrsync
emerge --sync
emerge --getbinpkg --noreplace \
	dev-build/cmake \
	dev-build/make \
	dev-vcs/git \
	dev-libs/libgcrypt \
	net-misc/curl \
	app-arch/xz-utils \
	virtual/pkgconfig \
	x11-libs/gtk+:3

git config --global --add safe.directory /workspace/encrypt
chmod 755 /workspace /workspace/encrypt /workspace/encrypt/pkg
mv "${source_ebuild}" "${versioned_ebuild}"
restore_ebuild() {
	if [ -f "${versioned_ebuild}" ]; then
		mv "${versioned_ebuild}" "${source_ebuild}"
	fi
}
trap restore_ebuild EXIT
printf '\nEGIT_COMMIT="%s"\n' "${GITHUB_SHA}" >> "${versioned_ebuild}"

cd pkg/gentoo
find . -type d -exec chmod 755 {} \;
find . -type f -exec chmod 644 {} \;
ebuild "app-crypt/encrypt/encrypt-${version}.ebuild" manifest
PKGDIR=/out ebuild "app-crypt/encrypt/encrypt-${version}.ebuild" package

if ! find /out -type f -name '*.gpkg.tar' -print -quit | grep -q .; then
	echo "Gentoo binary package was not produced" >&2
	exit 1
fi
CONTAINER
