#!/bin/sh

set -eu

architecture=${1:?Usage: install-dependencies.sh <arm64|x86_64>}
test "$(uname -m)" = "${architecture}"
sudo /opt/local/bin/port -v selfupdate
sudo /opt/local/bin/port install \
	pkgconfig libgcrypt curl xz \
	cairo +quartz \
	pango +quartz \
	glib2 +quartz \
	libepoxy +quartz \
	gtk3 +quartz \
	librsvg adwaita-icon-theme hicolor-icon-theme
test -x /opt/local/bin/gdk-pixbuf-query-loaders
test -f /opt/local/lib/gdk-pixbuf-2.0/2.10.0/loaders/libpixbufloader-svg.so
