TERMUX_PKG_HOMEPAGE=https://github.com/nocturnallamentx-hash/retk
TERMUX_PKG_DESCRIPTION="Modular reverse-engineering toolkit for ELF and PE binaries"
TERMUX_PKG_LICENSE="Apache-2.0"
TERMUX_PKG_MAINTAINER="@nocturnallamentx-hash"
TERMUX_PKG_VERSION="0.1.0"
TERMUX_PKG_SRCURL="https://github.com/nocturnallamentx-hash/retk/releases/download/v${TERMUX_PKG_VERSION}/retk-${TERMUX_PKG_VERSION}.tar.gz"
TERMUX_PKG_SHA256=82bf74478a8704791e9bb51e6b01999b5e8db84636ae97374be0bad4649e1d48
TERMUX_PKG_DEPENDS="capstone"
TERMUX_PKG_BUILD_DEPENDS="cmake, ninja"
TERMUX_PKG_AUTO_UPDATE=true
TERMUX_PKG_EXTRA_CONFIGURE_ARGS="
-DCMAKE_INSTALL_LIBDIR=lib
-DRETK_WERROR=OFF
"
