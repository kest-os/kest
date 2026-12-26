.include <src.opts.mk>

TESTSDIR=		${TESTSBASE}/sys

TESTS_SUBDIRS+=		aio
TESTS_SUBDIRS+=		capsicum
TESTS_SUBDIRS+=		devrandom
TESTS_SUBDIRS+=		fifo
TESTS_SUBDIRS+=		file
TESTS_SUBDIRS+=		fs
TESTS_SUBDIRS+=		geom
TESTS_SUBDIRS+=		kern
TESTS_SUBDIRS+=		kqueue
TESTS_SUBDIRS+=		mqueue
TESTS_SUBDIRS+=		net
TESTS_SUBDIRS+=		netinet
TESTS_SUBDIRS+=		netinet6
TESTS_SUBDIRS+=		netlink
TESTS_SUBDIRS+=		posixshm
TESTS_SUBDIRS+=		sys
TESTS_SUBDIRS+=		vfs
TESTS_SUBDIRS+=		vm

# Items not integrated into kyua runs by default
SUBDIR+=		pjdfstest
SUBDIR+=		common

.include <bsd.test.mk>
