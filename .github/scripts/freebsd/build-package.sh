#!/bin/sh

set -eu

: "${COMMON_SHA:?COMMON_SHA must be set}"
: "${ENCRYPT_TAG:?ENCRYPT_TAG must be set}"

make -C pkg/freebsd makesum \
	ENCRYPT_GH_TAGNAME="${ENCRYPT_TAG}" \
	ENCRYPT_COMMON_GH_TAGNAME="${COMMON_SHA}"
DEVELOPER=yes BATCH=yes make -C pkg/freebsd \
	ENCRYPT_GH_TAGNAME="${ENCRYPT_TAG}" \
	ENCRYPT_COMMON_GH_TAGNAME="${COMMON_SHA}"
DEVELOPER=yes BATCH=yes make -C pkg/freebsd package \
	ENCRYPT_GH_TAGNAME="${ENCRYPT_TAG}" \
	ENCRYPT_COMMON_GH_TAGNAME="${COMMON_SHA}"
mkdir -p packages/freebsd
find /usr/ports/packages -type f -name 'encrypt-*.pkg' \
	-exec cp {} packages/freebsd/ \;
test -n "$(find packages/freebsd -type f -name '*.pkg' -print -quit)"
