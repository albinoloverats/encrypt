# $FreeBSD$

PORTNAME=     encrypt
DISTVERSION=  2027.XX
CATEGORIES=   security

USE_GITHUB=   yes
GH_ACCOUNT=   albinoloverats
GH_PROJECT=   encrypt
#GH_TAGNAME=   ${DISTVERSION}
GH_TAGNAME=   5005c44cacf782a3cc78be6892d1f2073fb660e9

GH_TUPLE=     albinoloverats:common:e749f700e829b1ec161729cda2a7a4418077ff1b:common/common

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
