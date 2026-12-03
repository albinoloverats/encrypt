# $FreeBSD$

PORTNAME=     encrypt
DISTVERSION=  2027.01
CATEGORIES=   security

USE_GITHUB=   yes
GH_ACCOUNT=   albinoloverats
GH_PROJECT=   encrypt
ENCRYPT_GH_TAGNAME?= 80f0ac530e9f3ea35000d38f8f89415d459aa143
GH_TAGNAME?=  ${ENCRYPT_GH_TAGNAME}

ENCRYPT_COMMON_GH_TAGNAME?= e749f700e829b1ec161729cda2a7a4418077ff1b
GH_TUPLE=     albinoloverats:common:${ENCRYPT_COMMON_GH_TAGNAME}:common/common

MAINTAINER=   amanderson@albinoloverats.net
COMMENT=      Simple, cross platform, file encryption application

LICENSE=      GPLv3+

LIB_DEPENDS=  libgcrypt.so:security/libgcrypt          \
              libcurl.so:ftp/curl                      \
              liblzma.so:archivers/xz                  \
              libatk-1.0.so:accessibility/at-spi2-core \
              libharfbuzz.so:print/harfbuzz

USES=         cmake desktop-file-utils pkgconfig gettext-runtime gnome
USE_GNOME=    cairo gdkpixbuf glib20 gtk30 pango

CMAKE_ON=     BUILD_GUI
CMAKE_OFF=    BUILD_TESTS ENABLE_COVERAGE

.include <bsd.port.mk>
