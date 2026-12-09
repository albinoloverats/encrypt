#!/bin/sh

set -eu

mkdir -p merge/arm64 merge/x86_64 stage
tar -xzf artifacts/arm64/encrypt-arm64.tar.gz -C merge/arm64
tar -xzf artifacts/x86_64/encrypt-x86_64.tar.gz -C merge/x86_64
python3 .github/scripts/macos/merge-universal-app.py \
	merge/arm64/encrypt.app \
	merge/x86_64/encrypt.app \
	stage/encrypt.app

version=$(cat VERSION)
mkdir -p packages/macos
pkgbuild \
	--component "${PWD}/stage/encrypt.app" \
	--install-location /Applications \
	--identifier org.albinoloverats.encrypt \
	--version "${version}" \
	"packages/macos/encrypt-${version}-universal.pkg"
