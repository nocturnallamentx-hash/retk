PORTNAME=	retk
DISTVERSION=	0.1.0
CATEGORIES=	devel
MASTER_SITES=	GH
USE_GITHUB=	yes
GH_ACCOUNT=	nocturnallamentx-hash
GH_PROJECT=	retk
GH_TAGNAME=	v${DISTVERSION}

MAINTAINER=	nocturnal.lamentx@gmail.com
COMMENT=	Modular reverse-engineering toolkit for ELF and PE binaries
WWW=		https://github.com/nocturnallamentx-hash/retk

LICENSE=	APACHE20
LICENSE_FILE=	${WRKSRC}/LICENSE

LIB_DEPENDS=	libcapstone.so:devel/capstone

USES=		cmake pkgconfig
CMAKE_OFF=	RETK_WERROR
CMAKE_ARGS=	-DCMAKE_INSTALL_LIBDIR=lib

.include <bsd.port.mk>
