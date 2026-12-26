PROG=	vtfontcvt
SRCS=	vtfontcvt.c lz4.c
MAN=	vtfontcvt.8

# lz4 compression functionality
.PATH: ${SRCTOP}/sys/contrib/lz4
CFLAGS+= -I${SRCTOP}/sys/contrib/lz4

.include <bsd.prog.mk>
