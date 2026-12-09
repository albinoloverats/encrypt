#!/bin/sh

set -eu

package=${1:?Usage: build-package.sh <arch|debian|fedora|gentoo|slackware>}
workspace=${GITHUB_WORKSPACE:?GITHUB_WORKSPACE must be set}

if [ "${package}" = gentoo ]; then
	exec sh "${workspace}/.github/scripts/linux/build-gentoo-package.sh"
fi

output="${workspace}/packages/${package}"

mkdir -p "${output}"

case "${package}" in
	arch)
		image=archlinux:base-devel
		;;
	debian)
		image=debian:13
		;;
	fedora)
		image=fedora:latest
		;;
	slackware)
		image=registry.slackware.nl/slackware/slackware-builder:15.0
		;;
	*)
		echo "Unknown package target: ${package}" >&2
		exit 2
		;;
esac

docker run --rm -i \
	--volume "${workspace}:/workspace" \
	--volume "${output}:/out" \
	--workdir /workspace \
	"${image}" sh -s -- "${package}" <<'CONTAINER'
set -eu

package=$1

case "${package}" in
	arch)
		pacman -Syu --noconfirm
		pacman -S --needed --noconfirm \
			cmake git gtk3 libgcrypt curl xz pkgconf

		uid=$(stat -c '%u' /workspace)
		gid=$(stat -c '%g' /workspace)
		groupadd --gid "${gid}" builder
		useradd --uid "${uid}" --gid "${gid}" --create-home builder
		chown -R "${uid}:${gid}" /workspace/pkg/arch
		chown "${uid}:${gid}" /out
		mkdir -p /tmp/arch-packages
		chown "${uid}:${gid}" /tmp/arch-packages
		runuser -u builder -- env HOME=/home/builder \
			git config --global --add safe.directory /workspace
		runuser -u builder -- env HOME=/home/builder sh -c \
			'cd /workspace/pkg/arch && PKGDEST=/tmp/arch-packages makepkg --noconfirm --cleanbuild'
		version=$(cat VERSION)
		cp /tmp/arch-packages/encrypt-"${version}"-*.pkg.tar.zst /out/
		;;
	debian)
		apt-get update
		DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
			build-essential cmake debhelper-compat dpkg-dev fakeroot git pkg-config \
			libgcrypt20-dev libcurl4-openssl-dev liblzma-dev libgtk-3-dev
		git config --global --add safe.directory /workspace
		if [ ! -e debian ]; then
			ln -s pkg/debian debian
		fi
		dpkg-buildpackage --build=binary --no-sign
		cp ../encrypt_*.deb /out/
		;;
	fedora)
		dnf install -y \
			gcc make cmake git gzip rpm-build rpmdevtools \
			libcurl-devel libgcrypt-devel gtk3-devel pkgconf-pkg-config xz-devel
		git config --global --add safe.directory /workspace
		rpmbuild -bb --build-in-place pkg/fedora/encrypt.spec
		version=$(cat VERSION)
		find /root/rpmbuild/RPMS -type f -name "encrypt-${version}-*.rpm" -exec cp {} /out/ \;
		;;
	slackware)
		# The image's default mirror has intermittent TLS timeouts on hosted runners.
		printf '%s\n' 'https://slackware.uk/slackware/slackware64-15.0/' > /etc/slackpkg/mirrors
		slackpkg -batch=on -default_answer=y update
		slackpkg -batch=on -default_answer=y install \
			at-spi2-core libXau libjpeg-turbo atk libXcomposite libpng \
			binutils libXcursor libssh2 cairo libXdamage libtiff dbus \
			libXdmcp libxcb fontconfig libXext libxkbcommon freetype \
			libXfixes libxml2 fribidi libXft make gc libXi mesa gcc \
			libXinerama pango gdk-pixbuf2 libXrandr pcre glib2 libXrender \
			pixman graphite2 libXtst shared-mime-info gtk+3 libarchive \
			wayland harfbuzz libepoxy xorgproto krb5 libglvnd zstd \
			libX11 libidn2 cmake git libgcrypt curl xz pkgconf
		git config --global --add safe.directory /workspace
		sh pkg/slackware/slack-make
		version=$(cat VERSION)
		cp "encrypt-${version}-$(uname -m)-1aa.tgz" /out/
		;;
esac
CONTAINER
