Summary: A simple, X-platform, encryption application
Name: encrypt
Version: 2027.XX
Release: 1
URL: https://albinoloverats.net/projects/%{name}
License: GPL-3.0-or-later
BuildRequires: cmake
BuildRequires: gcc
BuildRequires: gzip
BuildRequires: git
BuildRequires: libcurl-devel
BuildRequires: libgcrypt-devel
BuildRequires: gtk3-devel
BuildRequires: pkgconf-pkg-config
BuildRequires: xz-devel

%description
Encrypt is a simple, cross-platform file encryption application
with both graphical and command-line interfaces.

It supports a range of encryption algorithms, key derivation
options and compression, with a consistent interface across
supported operating systems.

%changelog
* Fri Nov 20 2026 Ashley Anderson <amanderson@albinoloverats.net> - 2027.XX-1
- Release of version 2027.XX - see README for details

%build
%cmake                          \
	-DCMAKE_BUILD_TYPE=Release  \
	-DCMAKE_INSTALL_PREFIX=/usr \
	-DBUILD_GUI=ON              \
	-DBUILD_TESTS=OFF           \
	-DENABLE_COVERAGE=OFF
%cmake_build

%install
%cmake_install

%files
%defattr(-,root,root)
%{_bindir}/encrypt
%{_bindir}/decrypt
%{_datadir}/encrypt/encrypt.glade
%{_datadir}/encrypt/magic
%{_datadir}/encrypt/encryptrc
%{_datadir}/applications/encrypt.desktop
%{_datadir}/pixmaps/encrypt.svg
%{_datadir}/pixmaps/encrypt.png
%{_datadir}/pixmaps/encrypt_button.svg
%{_datadir}/pixmaps/encrypt_button.png
%{_datadir}/pixmaps/encrypt_key.png
%{_datadir}/bash-completion/completions/encrypt
%{_datadir}/zsh/site-functions/_encrypt
%{_mandir}/man1/encrypt.1.gz
