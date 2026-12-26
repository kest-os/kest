.include <src.opts.mk>

SUBDIR=	libsa \
	liblua \
	lua \
	defaults \
	fonts \
	images \
	man \
	efi

SUBDIR_DEPEND_liblua=	libsa
SUBDIR_DEPEND_lua=	libsa liblua
SUBDIR_DEPEND_defaults=	libsa
SUBDIR_DEPEND_fonts=	libsa
SUBDIR_DEPEND_images=	libsa
SUBDIR_DEPEND_man=	libsa
SUBDIR_DEPEND_efi=	libsa lua

SUBDIR_PARALLEL=	yes

.include <bsd.subdir.mk>
