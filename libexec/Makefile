.include <src.opts.mk>

SUBDIR=	flua \
	getty \
	rc \
	revnetgroup \
	rpc.rquotad \
	rpc.rstatd \
	rpc.rusersd \
	rpc.rwalld \
	rpc.sprayd \
	rtld-elf \
	save-entropy \
	ulog-helper

SUBDIR.${MK_TESTS}+=		tests
SUBDIR.${MK_TESTS_SUPPORT}+=	atf

.include <bsd.subdir.mk>
