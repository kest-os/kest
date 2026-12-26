# Directories to include in cscope name file and TAGS.
CSCOPEDIRS=	bsm cam compat conf contrib crypto ddb dev fs gdb \
		geom isa kern libkern net net80211 \
		netgraph netinet netinet6 netipsec netlink netpfil \
		netsmb nfs nfsclient nfsserver opencrypto \
		rpc security sys teken tests ufs vm xdr ${CSCOPE_ARCHDIR}
.if !defined(CSCOPE_ARCHDIR)
CSCOPE_ARCHDIR = amd64 x86
.endif

HTAGSFLAGS+= -at `awk -F= '/^RELEASE *=/{release=$2}; END {print "FreeBSD", release, "kernel"}' < conf/newvers.sh`

# You need the devel/cscope port for this.
cscope: cscope.out
cscope.out: ${.CURDIR}/cscope.files
	cd ${.CURDIR}; cscope -k -buq -p4 -v

${.CURDIR}/cscope.files: .PHONY
	cd ${.CURDIR}; \
		find ${CSCOPEDIRS} -name "*.[chSsly]" -a -type f > ${.TARGET}

cscope-clean:
	cd ${.CURDIR}; \
	    rm -f cscope.files cscope.out cscope.in.out cscope.po.out

# You need the devel/global and one of editor/emacs* ports for that.
TAGS ${.CURDIR}/TAGS: ${.CURDIR}/cscope.files
	rm -f ${.CURDIR}/TAGS
	cd ${.CURDIR}; xargs etags -a < ${.CURDIR}/cscope.files

.if !(make(cscope) || make(cscope-clean) || make(TAGS))
.include <src.opts.mk>

.include <bsd.subdir.mk>
.endif
