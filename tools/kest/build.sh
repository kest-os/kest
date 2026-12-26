#!/bin/sh
# Run only inside the disposable FreeBSD builder started by build.py.
set -eu
set -o pipefail

test "$(kenv smbios.system.product)" = KestBuilder

# Give each snapshot an empty source tree, even when reusing the object disk.
extract_sources() {
    mkdir -p "$1"
    mount -t tmpfs tmpfs "$1"
    # Read 1 MiB at a time from the virtual disk. tar counts 512-byte blocks.
    tar -b 2048 -xf /dev/vtbd1 -C "$1"
}

if [ "$1" = try ]; then
    try_dir=$2
    try_suite=$3
    extract_sources /usr/src
    cd /usr/src
    # Hide the release's tests so only freshly installed cases can run.
    if [ ! -d "/usr/tests/$try_suite" ]; then
        echo "No /usr/tests/$try_suite on the release VM. Use ./kest build."
        exit 1
    fi
    mount -t tmpfs tmpfs "/usr/tests/$try_suite"
    # Record every destination installed by make so INTERNALPROG or a skipped
    # binary/script/link install cannot silently test the release VM's old file.
    cat > /tmp/kest-install <<'EOF'
#!/bin/sh
set -eu
/usr/bin/install "$@"
while [ "$#" -gt 0 ]; do
    case "$1" in
    -d) exit 0 ;;
    -B|-D|-M|-T|-f|-g|-h|-l|-m|-o|-N) shift 2 ;;
    --) shift; break ;;
    -*) shift ;;
    *) break ;;
    esac
done
[ "$#" -ge 2 ] || exit 0
eval "dest=\${$#}"
if [ -d "$dest" ]; then
    n=$(($# - 1))
    i=1
    while [ "$i" -le "$n" ]; do
        eval "src=\${$i}"
        printf '%s/%s\n' "${dest%/}" "$(basename "$src")" >> /tmp/kest-installed
        i=$((i + 1))
    done
else
    printf '%s\n' "$dest" >> /tmp/kest-installed
fi
EOF
    chmod +x /tmp/kest-install
    : > /tmp/kest-installed
    try_make() {
        make -s SRCCONF=/usr/src/tools/kest/src.conf __MAKE_CONF=/dev/null -C "$try_dir" "$@"
    }
    check_link_pairs() {
        kind=$1
        shift
        while [ "$#" -ge 2 ]; do
            src=$1
            dst=$2
            shift 2
            checked=1
            if ! grep -Fxq "$dst" /tmp/kest-installed; then
                echo "Expected $kind $dst -> $src was not installed by $try_dir. Use ./kest build."
                exit 1
            fi
            if [ "$kind" = link ] && ! [ "$src" -ef "$dst" ]; then
                echo "Expected link $dst -> $src does not match installed target in $try_dir. Use ./kest build."
                exit 1
            fi
            if [ "$kind" = symlink ] && ! [ -L "$dst" ]; then
                echo "Expected symlink $dst -> $src is not a symlink in $try_dir. Use ./kest build."
                exit 1
            fi
        done
    }
    record_release_links() {
        [ -e "$1" ] && [ ! -d "$1" ] || return 0
        old_ino=$(stat -f '%d:%i' "$1")
        for root_dir in /bin /sbin /usr/bin /usr/sbin /usr/libexec /lib /usr/lib; do
            [ -d "$root_dir" ] || continue
            # -L catches both hard links and symlinks resolving to the release target.
            (find -L "$root_dir" -xdev -samefile "$1" 2>/dev/null || true) | while IFS= read -r alias_path; do
                printf '%s %s\n' "$old_ino" "$alias_path" >> /tmp/kest-release-links
            done
        done
    }
    record_link_dests() {
        while [ "$#" -ge 2 ]; do
            record_release_links "$2"
            shift 2
        done
    }
    record_make_targets() {
        # Usage: record_make_targets [extra make args...]
        r_prog=$(try_make "$@" -V PROG -V PROG_CXX 2>/dev/null | awk 'NF { print; exit }')
        if [ -n "$r_prog" ]; then
            r_bin=$(try_make "$@" -V BINDIR 2>/dev/null || true)
            r_name=$(try_make "$@" -V PROGNAME 2>/dev/null || true)
            [ -n "$r_bin" ] && record_release_links "${r_bin%/}/$r_prog"
            [ -n "$r_bin" ] && record_release_links "${r_bin%/}/${r_name:-$r_prog}"
        fi
        r_progs=$(try_make "$@" -V PROGS -V PROGS_CXX 2>/dev/null | tr '\n' ' ')
        if [ -n "$(printf '%s' "$r_progs" | tr -d '[:space:]')" ]; then
            r_dbin=$(try_make "$@" -V BINDIR 2>/dev/null || true)
            for p in $r_progs; do
                p_bin=$(try_make "$@" -V "BINDIR.$p" 2>/dev/null || true)
                p_name=$(try_make "$@" -V "PROGNAME.$p" 2>/dev/null || true)
                p_dir=${p_bin:-$r_dbin}
                [ -n "$p_dir" ] && record_release_links "${p_dir%/}/${p_name:-$p}"
            done
        fi
        r_scripts=$(try_make "$@" -V SCRIPTS 2>/dev/null | tr '\n' ' ')
        if [ -n "$(printf '%s' "$r_scripts" | tr -d '[:space:]')" ]; then
            r_sdir=$(try_make "$@" -V SCRIPTSDIR 2>/dev/null || true)
            for s in $r_scripts; do
                stail=${s##*/}
                s_dir=$(try_make "$@" -V "SCRIPTSDIR_$stail" 2>/dev/null || true)
                s_name=$(try_make "$@" -V "SCRIPTSNAME_$stail" 2>/dev/null || true)
                s_base=${s_dir:-$r_sdir}
                [ -n "$s_base" ] && record_release_links "${s_base%/}/${s_name:-${stail%.*}}"
            done
        fi
        r_shlib=$(try_make "$@" -V SHLIB_NAME 2>/dev/null || true)
        if [ -n "$r_shlib" ]; then
            r_shdir=$(try_make "$@" -V SHLIBDIR 2>/dev/null || true)
            [ -n "$r_shdir" ] && record_release_links "${r_shdir%/}/$r_shlib"
        fi
        r_links=$(try_make "$@" -V LINKS 2>/dev/null | tr '\n' ' ')
        if [ -n "$(printf '%s' "$r_links" | tr -d '[:space:]')" ]; then
            # shellcheck disable=SC2086
            record_link_dests $r_links
        fi
        r_symlinks=$(try_make "$@" -V SYMLINKS 2>/dev/null | tr '\n' ' ')
        if [ -n "$(printf '%s' "$r_symlinks" | tr -d '[:space:]')" ]; then
            # shellcheck disable=SC2086
            record_link_dests $r_symlinks
        fi
    }
    : > /tmp/kest-release-links
    case "$try_dir" in
    tests/*) ;;
    *)
        internal=$(try_make -V INTERNALPROG)
        if [ -n "$internal" ]; then
            echo "INTERNALPROG suppresses installation in $try_dir. Use ./kest build."
            exit 1
        fi
        # Record release files owned by the canonical directory path, the
        # committed baseline Makefile (e.g. usr.bin/xinstall -> /usr/bin/install),
        # and the working-tree Makefile so renames or dropped aliases cannot
        # leave stale release files behind.
        case "$try_dir" in
        bin/*|sbin/*) record_release_links "/$try_dir" ;;
        usr.bin/*) record_release_links "/usr/bin/${try_dir#usr.bin/}" ;;
        usr.sbin/*) record_release_links "/usr/sbin/${try_dir#usr.sbin/}" ;;
        libexec/*) record_release_links "/usr/libexec/${try_dir#libexec/}" ;;
        esac
        if [ -f /usr/src/.kest-baseline.mk ]; then
            record_make_targets -f /usr/src/.kest-baseline.mk
        fi
        record_make_targets
        prog=$(try_make -V PROG -V PROG_CXX | awk 'NF { print; exit }')
        bindir=$(try_make -V BINDIR)
        progname=$(try_make -V PROGNAME)
        progs=$(try_make -V PROGS -V PROGS_CXX | tr '\n' ' ')
        default_bindir=$bindir
        scripts=$(try_make -V SCRIPTS | tr '\n' ' ')
        default_sdir=$(try_make -V SCRIPTSDIR)
        shlib=$(try_make -V SHLIB_NAME)
        shlibdir=$(try_make -V SHLIBDIR)
        ;;
    esac
    rm -f /usr/src/.kest-baseline.mk
    try_make obj
    # A pipe keeps Clang from wrapping and coloring diagnostics for the serial TTY.
    try_make all install INSTALL=/tmp/kest-install 2>&1 | cat
    case "$try_dir" in
    tests/*) ;;
    *)
        checked=0
        if [ -n "${prog:-}" ]; then
            expected="${bindir%/}/${progname:-$prog}"
            checked=1
            if ! grep -Fxq "$expected" /tmp/kest-installed; then
                echo "Expected executable $expected was not installed by $try_dir. Use ./kest build."
                exit 1
            fi
        fi
        if [ -n "$(printf '%s' "${progs:-}" | tr -d '[:space:]')" ]; then
            for p in $progs; do
                p_bin=$(try_make -V "BINDIR.$p")
                p_name=$(try_make -V "PROGNAME.$p")
                expected="${p_bin:-$default_bindir}"
                expected="${expected%/}/${p_name:-$p}"
                checked=1
                if ! grep -Fxq "$expected" /tmp/kest-installed; then
                    echo "Expected executable $expected was not installed by $try_dir. Use ./kest build."
                    exit 1
                fi
            done
        fi
        if [ -n "$(printf '%s' "${scripts:-}" | tr -d '[:space:]')" ]; then
            for s in $scripts; do
                stail=${s##*/}
                s_dir=$(try_make -V "SCRIPTSDIR_$stail")
                s_name=$(try_make -V "SCRIPTSNAME_$stail")
                expected="${s_dir:-$default_sdir}"
                expected="${expected%/}/${s_name:-${stail%.*}}"
                checked=1
                if ! grep -Fxq "$expected" /tmp/kest-installed; then
                    echo "Expected script $expected was not installed by $try_dir. Use ./kest build."
                    exit 1
                fi
            done
        fi
        if [ -n "${shlib:-}" ]; then
            expected="${shlibdir%/}/$shlib"
            checked=1
            if ! grep -Fxq "$expected" /tmp/kest-installed; then
                echo "Expected library $expected was not installed by $try_dir. Use ./kest build."
                exit 1
            fi
        fi
        links=$(try_make -V LINKS | tr '\n' ' ')
        if [ -n "$(printf '%s' "$links" | tr -d '[:space:]')" ]; then
            # shellcheck disable=SC2086
            check_link_pairs link $links
        fi
        symlinks=$(try_make -V SYMLINKS | tr '\n' ' ')
        if [ -n "$(printf '%s' "$symlinks" | tr -d '[:space:]')" ]; then
            # shellcheck disable=SC2086
            check_link_pairs symlink $symlinks
        fi
        if [ "$checked" -eq 0 ] && ! grep -Evq '^/(usr/tests|usr/lib/debug|usr/share/man)/' /tmp/kest-installed; then
            echo "No system artifact installed by $try_dir (only tests). Use ./kest build."
            exit 1
        fi
        # Remove any stale release hard link or symlink to a replaced target that
        # the working tree no longer installs (e.g. removed LINKS=/SYMLINKS= alias).
        while read -r old_ino alias_path; do
            [ -n "$alias_path" ] || continue
            if grep -Fxq "$alias_path" /tmp/kest-installed; then
                continue
            fi
            if [ -L "$alias_path" ] || { [ -e "$alias_path" ] && [ "$(stat -f '%d:%i' "$alias_path")" = "$old_ino" ]; }; then
                rm -f "$alias_path"
            fi
        done < /tmp/kest-release-links
        ;;
    esac
    if [ ! -f "/usr/tests/$try_suite/Kyuafile" ]; then
        echo "No tests installed in /usr/tests/$try_suite. Use ./kest build."
        exit 1
    fi
    exit 0
fi

# The drive order matches build.py. Only the object disk survives a build.
swapon /dev/vtbd4
if [ "$1" = new ]; then
    newfs -j /dev/vtbd2 >/dev/null
fi
mkdir /work
# A normal read-write mount refuses an unclean journaled UFS disk.
# Replaying its journal can leave incomplete objects looking up to date.
if ! mount -o noatime /dev/vtbd2 /work; then
    echo "Cannot mount the object disk. Remove .cache/kest/work.raw and run ./kest build."
    exit 1
fi
mkdir -p /work/obj
extract_sources /work/src
cd /work/src
export MAKEOBJDIRPREFIX=/work/obj

build() {
    echo "make $*"
    # During long parallel builds, show one current target per minute.
    if ! make SRCCONF=/work/src/tools/kest/src.conf __MAKE_CONF=/dev/null "$@" 2>&1 | tee /work/make.log | awk '
        /^>>>|error:/ || (/^--- .* ---$/ && systime() - last >= 60) {
            print
            fflush()
            last = systime()
        }
    '; then
        grep -E -B 2 -A 2 'Error code|Fatal errors|No such file|cannot open|don'\''t know how' /work/make.log | tail -n 30 || true
        tail -n 20 /work/make.log
        exit 1
    fi
}

jobs=$(sysctl -n hw.ncpu)
if [ "$1" != kernel ]; then
    build -j"$jobs" buildworld
fi
build -j"$jobs" buildkernel KERNCONF=KEST

if [ "$1" = kernel ]; then
    mount /dev/gpt/kestroot /mnt
else
    gpart create -s gpt vtbd3
    gpart add -a 1m -s 64m -t efi vtbd3
    gpart add -a 1m -t freebsd-ufs -l kestroot vtbd3
    newfs_msdos -F 32 -c 1 /dev/vtbd3p1
    newfs -U /dev/vtbd3p2 >/dev/null
    mount /dev/vtbd3p2 /mnt
    build -j"$jobs" installworld DESTDIR=/mnt
    build distribution DESTDIR=/mnt
    echo '/dev/gpt/kestroot / ufs rw,noatime 1 1' > /mnt/etc/fstab
    printf '%s\n' \
        'hostname="kest"' \
        'devmatch_enable="NO"' \
        'background_fsck="NO"' > /mnt/etc/rc.conf
    printf '%s\n' \
        'autoboot_delay="0"' \
        'beastie_disable="YES"' > /mnt/boot/loader.conf
    echo 'Kest (amd64)' > /mnt/etc/motd.template
fi
build -j"$jobs" installkernel KERNCONF=KEST DESTDIR=/mnt
if [ "$1" != kernel ]; then
    mkdir -p /mnt/boot/efi
    mount_msdosfs /dev/vtbd3p1 /mnt/boot/efi
    mkdir -p /mnt/boot/efi/EFI/BOOT
    cp /mnt/boot/loader.efi /mnt/boot/efi/EFI/BOOT/BOOTX64.EFI
    # Include the EFI partition. Omit timestamps and mtree's host header.
    echo "Hashing installed files"
    files=$(LC_ALL=C mtree -cn -k type,uid,gid,mode,flags,nlink,link,sha256digest -p /mnt | sha256)
    echo "Installed files SHA-256 $files"
    umount /mnt/boot/efi
fi
kernel_build_id() {
    readelf -n "$1" | awk '/Build ID:/ { print $NF; exit }'
}
built=/work/obj/work/src/amd64.amd64/sys/KEST/kernel
installed=/mnt/boot/kernel/kernel
cmp -s "$built" "$installed"
build_id=$(kernel_build_id "$built")
installed_id=$(kernel_build_id "$installed")
[ -n "$build_id" ] && [ "$build_id" = "$installed_id" ]
echo "Kernel build-id $installed_id"
echo "Kernel SHA-256 $(sha256 -q "$installed")"
umount /mnt
cd /
umount /work/src
umount /work
