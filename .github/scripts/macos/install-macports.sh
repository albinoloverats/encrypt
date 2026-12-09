#!/bin/sh

set -eu

installer_pkg="${RUNNER_TEMP}/MacPorts-2.12.7-15-Sequoia.pkg"
curl --fail --location --retry 5 \
	"https://github.com/macports/macports-base/releases/download/v2.12.7/MacPorts-2.12.7-15-Sequoia.pkg" \
	--output "${installer_pkg}"
sudo installer -pkg "${installer_pkg}" -target /
printf '%s\n' "/opt/local/bin" "/opt/local/sbin" >> "${GITHUB_PATH}"
