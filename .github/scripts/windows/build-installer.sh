#!/bin/sh

set -eu

version=$(cat VERSION)
vi_version=$(awk -F. '
	NF > 4 { exit 1 }
	{
		for (i = 1; i <= 4; i++) {
			value = (i <= NF ? $i : 0)
			if (value !~ /^[0-9]+$/ || value > 65535) exit 1
			printf "%s%d", (i == 1 ? "" : "."), value
		}
		printf "\n"
	}' VERSION)
makensis_path=$(cygpath -u "$(command -v makensis)")
nsis_root=$(dirname "$(dirname "${makensis_path}")")
nsis_language_dir="${nsis_root}/share/nsis/Contrib/Language files"
test -d "${nsis_language_dir}"
cp pkg/windows/British.nlf "${nsis_language_dir}/British.nlf"
cp pkg/windows/British.nsh "${nsis_language_dir}/British.nsh"
cd pkg/windows
MSYS2_ARG_CONV_EXCL=/D makensis \
	"/DPRODUCT_VERSION=${version}" \
	"/DVI_PRODUCT_VERSION=${vi_version}" \
	encrypt.nsi
installer="encrypt-${version}-install.exe"
test -s "${installer}"
mkdir -p ../../packages/windows
mv "${installer}" ../../packages/windows/
