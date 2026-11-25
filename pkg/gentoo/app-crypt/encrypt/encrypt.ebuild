# Copyright © 2005-2026 albinoloverats ~ Software Development

EAPI=8

DESCRIPTION="A simple, cross-platform file encryption application with both graphical and command-line interfaces"
HOMEPAGE="https://albinoloverats.net/projects/encrypt"

LICENSE="GPL-3"
SLOT="0"
KEYWORDS="amd64"

DEPEND="
	x11-libs/gtk+:3
	dev-libs/libgcrypt
	net-misc/curl
	app-arch/xz-utils"
RDEPEND="${DEPEND}"
BDEPEND="
	dev-build/cmake
	dev-vcs/git
	virtual/pkgconfig"

inherit cmake git-r3

EGIT_REPO_URI="https://github.com/albinoloverats/encrypt.git"

src_configure() {
	local mycmakeargs=(
		-DCMAKE_BUILD_TYPE=Release
		-DCMAKE_INSTALL_PREFIX=/usr
		-DBUILD_GUI=ON
		-DBUILD_TESTS=OFF
		-DENABLE_COVERAGE=OFF
	)

	cmake_src_configure
}
