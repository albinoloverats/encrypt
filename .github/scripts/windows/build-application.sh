#!/bin/sh

set -eu

install_prefix=$(cygpath -m "${PWD}/stage")
cmake -S . -B build -G Ninja \
	-DCMAKE_BUILD_TYPE=Release \
	-DCMAKE_INSTALL_PREFIX="${install_prefix}" \
	-DBUILD_GUI=ON \
	-DBUILD_TESTS=OFF \
	-DENABLE_COVERAGE=OFF
cmake --build build --parallel
cmake --install build
test -x stage/encrypt.exe
test -f stage/lib/gdk-pixbuf-2.0/2.10.0/loaders/pixbufloader_svg.dll
test -f stage/share/glib-2.0/schemas/gschemas.compiled
