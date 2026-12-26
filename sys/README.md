# Kest Kernel Source

This directory contains the `amd64` kernel built by Kest. There is a single
kernel configuration—`sys/amd64/conf/KEST`—built statically (`NO_MODULES=yes`)
with debug symbols (`DEBUG=-g`), runtime invariants (`INVARIANTS`, `WITNESS`,
`DEADLKRES`), `VIMAGE` network virtualization, and fast-fail panic traces
(`KDB`, `KDB_TRACE`, `KDB_UNATTENDED`, `PANIC_REBOOT_WAIT_TIME=0`, `DDB`).

## Rebuild & Verify

From the repository root:

```sh
./kest build kernel                 # Incremental rebuild + running kern.build_id check
./kest test sys/kern/pipe           # Run targeted kernel Kyua tests
```

## Layout

| Directory | Role |
| --- | --- |
| `amd64/`, `x86/` | 64-bit x86 architecture, trap/syscall entry, locore, CPU/APIC/IOMMU |
| `conf/` | Kernel build glue (`files`, `files.amd64`, `files.x86`, `kern.*.mk`) |
| `kern/` | Core kernel: scheduler (`SCHED_ULE`), IPC, VFS, jails, syscalls, locking |
| `vm/` | Virtual memory, pmap, page allocator, UMA, pager |
| `sys/` | Kernel and shared user/kernel headers |
| `libkern/` | Kernel runtime helpers |
| `ufs/`, `fs/` | Filesystems (`FFS`/`UFS`, `tmpfs`, `devfs`, `msdosfs`, `p9fs`, `procfs`, `pseudofs`, `fifofs`) |
| `geom/` | Block storage layer (`GEOM_LABEL`, `md`, etc.) |
| `dev/` | Active drivers (`acpi`, `pci`, `uart`, `virtio/*`, `random`, `kvm_clock`, etc.) |
| `net/`, `netinet/`, `netinet6/`, `netlink/` | Core networking, IPv4/IPv6, `epair`/`VIMAGE`, BPF, netlink |
| `ddb/`, `gdb/` | Interactive kernel debugger (`DDB`) and remote GDB stub |
| `security/` | Audit and MAC syscall stubs compiled as standard kernel sources |
| `compat/` | `compat/x86bios` compiled via PCI support (other compat layers unused) |
| `contrib/` | Vendored kernel code (ACPICA, ConcurrencyKit, LZ4, zlib, zstd, etc.) |
| `tools/` | Kernel code generators (see `sys/tools/syscalls/README.md` for `syscalls.master`) |

Other directories currently retained in `sys/` (such as `cam/`, `net80211/`,
`netgraph/`, `netipsec/`, `netpfil/`, `opencrypto/`) are not compiled into
`KEST` today; their headers remain coupled to kept userland tools or
`/usr/include` installs.
