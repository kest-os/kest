.include <src.opts.mk>

FILESGROUPS=	FILES
FILES=	ascii birthtoken bsd-family-tree committers-doc.dot committers-ports.dot \
	committers-src.dot flowers \
	iso3166 iso639 latin1 mdoc.template operator pci_vendors \
	scsi_modes usb_vendors \
	organization.dot

FILESDIR=	${BINDIR}/misc

.if ${MK_EE} != "no"
FILESGROUPS+=	EE
EE=		init.ee
EEDIR=		${FILESDIR}
EEPACKAGE=	ee
.endif

.include <bsd.prog.mk>
