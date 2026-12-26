.include <src.opts.mk>

SUBDIR=adjkerntz \
	camcontrol \
	clri \
	comcontrol \
	conscontrol \
	ddb \
	devd \
	devfs \
	devmatch \
	dhclient \
	dmesg \
	dump \
	dumpfs \
	dumpon \
	etherswitchcfg \
	ffsinfo \
	fsck \
	fsck_ffs \
	fsck_msdosfs \
	fsdb \
	fsirand \
	geom \
	ggate \
	growfs \
	ifconfig \
	reroot_seed \
	.WAIT \
	init \
	kldconfig \
	kldload \
	kldstat \
	kldunload \
	ldconfig \
	md5 \
	mdconfig \
	mdmfs \
	mknod \
	mksnap_ffs \
	mount \
	mount_cd9660 \
	mount_fusefs \
	mount_msdosfs \
	mount_nfs \
	mount_nullfs \
	mount_udf \
	mount_unionfs \
	newfs \
	newfs_msdos \
	nfsiod \
	nos-tun \
	nvmecontrol \
	pfilctl \
	rcorder \
	reboot \
	recoverdisk \
	restore \
	route \
	savecore \
	setkey \
	shutdown \
	swapon \
	sysctl \
	tunefs \
	umbctl \
	umount

.if ${MK_INET} != "no" || ${MK_INET6} != "no"
SUBDIR+=	ping
.endif

SUBDIR.${MK_INET6}+=	rtsol
SUBDIR.${MK_VERIEXEC}+=	veriexec

SUBDIR.${MK_TESTS}+=	tests

.include <bsd.arch.inc.mk>

SUBDIR_PARALLEL=

.include <bsd.prog.mk>

.include <bsd.subdir.mk>
