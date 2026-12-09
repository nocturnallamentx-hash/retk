TERMUX_PKG_HOMEPAGE=https://github.com/nocturnallamentx-hash/retk
TERMUX_PKG_DESCRIPTION="Modular reverse-engineering toolkit for ELF and PE binaries"
TERMUX_PKG_LICENSE="Apache-2.0"
TERMUX_PKG_MAINTAINER="@nocturnallamentx-hash"
TERMUX_PKG_VERSION="0.2.0"
TERMUX_PKG_SRCURL="https://github.com/nocturnallamentx-hash/retk/releases/download/v${TERMUX_PKG_VERSION}/retk-${TERMUX_PKG_VERSION}.tar.gz"
TERMUX_PKG_SHA256=071e0c3a38baa99733bbc0fa1a34c5f403fe87c0e0a215c1c712f6fd090b81a4
TERMUX_PKG_DEPENDS="capstone"
TERMUX_PKG_BUILD_DEPENDS="cmake, ninja"
TERMUX_PKG_AUTO_UPDATE=true
TERMUX_PKG_EXTRA_CONFIGURE_ARGS="
-DCMAKE_INSTALL_LIBDIR=lib
-DRETK_WERROR=OFF
"
