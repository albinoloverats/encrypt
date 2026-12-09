#!/bin/sh

set -eu

architecture=${1:?Usage: build-application.sh <arm64|x86_64>}
stage="${PWD}/stage"
cmake -S . -B build \
	-DCMAKE_BUILD_TYPE=Release \
	-DCMAKE_INSTALL_PREFIX="${stage}" \
	-DCMAKE_OSX_ARCHITECTURES="${architecture}" \
	-DBUILD_GUI=ON \
	-DBUILD_TESTS=OFF \
	-DENABLE_COVERAGE=OFF
cmake --build build --parallel
cmake --install build
test -d "${stage}/encrypt.app"
test -x "${stage}/encrypt.app/Contents/MacOS/encrypt"

mkdir -p artifacts
tar -czf "artifacts/encrypt-${architecture}.tar.gz" \
	-C "${stage}" encrypt.app
