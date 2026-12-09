#!/bin/sh

set -eu

version=$(cat VERSION)
ips_version=$(printf '%s\n' "$version" | awk -F. -v OFS=. '{$NF += 0; print}')
cmake -S . -B build \
	-DCMAKE_BUILD_TYPE=Release \
	-DCMAKE_INSTALL_PREFIX=/usr \
	-DBUILD_GUI=ON \
	-DBUILD_TESTS=OFF \
	-DENABLE_COVERAGE=OFF
cmake --build build --parallel
DESTDIR="${PWD}/stage" cmake --install build
sed "s|pkg://local/encrypt@[^\\\"]*|pkg://local/encrypt@${ips_version}|" \
	pkg/solaris/encrypt.p5m > encrypt.p5m
pkgdepend generate -md stage encrypt.p5m > encrypt.p5m.2
pkgdepend resolve -m encrypt.p5m.2
pkgrepo create repo
pkgrepo -s repo set publisher/prefix=local
pkgsend -s repo publish -d stage encrypt.p5m.2.res
mkdir -p packages/solaris
pkgrecv -s repo -a -d "packages/solaris/encrypt-${version}.p5p" \
	"pkg://local/encrypt@${ips_version}"
test -s "packages/solaris/encrypt-${version}.p5p"
