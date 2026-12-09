Name:           retk
Version:        0.2.0
Release:        1%{?dist}
Summary:        Modular reverse-engineering toolkit for ELF and PE binaries
License:        Apache-2.0
URL:            https://github.com/nocturnallamentx-hash/retk
Source0:        %{url}/releases/download/v%{version}/retk-%{version}.tar.gz
BuildRequires:  cmake
BuildRequires:  gcc
BuildRequires:  ninja-build
BuildRequires:  pkgconfig
BuildRequires:  capstone-devel
Requires:       capstone

%description
RETK loads ELF and PE binaries without executing them and exposes
sections, symbols, imports, printable strings, SHA-256 hashes,
disassembly and an analysis agent through a small C API and a CLI.
It also speaks the Model Context Protocol over stdio, so AI clients
can call the same engine as tools.

%prep
%autosetup -n retk-%{version}

%build
%cmake -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo -DRETK_WERROR=OFF
%cmake_build

%check
%ctest

%install
%cmake_install

%files
%license LICENSE
%doc README.md
%{_bindir}/retk
%{_mandir}/man1/retk.1*
%{_includedir}/retk/
%{_libdir}/libretk_core.a
%{_libdir}/pkgconfig/retk_core.pc

%changelog
* Wed Dec 09 2026 nocturnallamentx-hash <nocturnal.lamentx@gmail.com> - 0.2.0-1
- entropy, xrefs, assemble, emulate and inspect commands.

* Tue Dec 08 2026 nocturnallamentx-hash <nocturnal.lamentx@gmail.com> - 0.1.0-1
- Initial package.
