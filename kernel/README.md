# External Pinned Linux Kernel Engine (`kernel/`)

Kest treats Linux strictly as an external, pinned hardware-driver and syscall engine
beneath `kest-pal`. **Linux source trees, tarballs, and compiled binaries are never
checked into git.**

## Files

- `kernel.lock`: Pinned upstream Linux release version, download URL, and verified
  SHA-256 checksum.
- `Kconfig.kest`: Minimal fast-boot `x86_64` Kconfig fragment applied deterministically
  on top of `allnoconfig` (every single assignment is audited against the resolved
  `.config` before compiling and on cache hits):
  - Core, KVM/`virtio-*` (including `DRM_VIRTIO_GPU_KMS`), EROFS+xattr/ext4/dm-verity
    (+ built-in SHA-256)/overlayfs, Landlock/seccomp/namespaces, `io_uring`, and
    `sched_ext` are built-in (`=y`) for sub-500ms direct `-kernel` KVM boot.
  - Bare-metal Dell Latitude 5420 & KVM audio drivers (Intel Iris Xe `i915` + `USERPTR`,
    AX201/AX210 `iwlwifi` + Bluetooth, `virtio-snd`, Intel SOF + Realtek/HDMI HDA audio,
    Tiger Lake LPSS/pinctrl/GPIO + I2C HID Precision Touchpad, ACPI EC + `intel_idle`
    S0ix + INT340X thermal, NVMe, xHCI USB + UCSI Type-C) are built cleanly as loadable
    modules (`=m`) where appropriate so `vmlinuz` stays tiny and fast.
- `latitude5420.toml`: Tier-1 Dell Latitude 5420 required Kconfig symbols and Intel
  firmware globs audited at test time and bundled by `./kest image --profile latitude5420`.
- `build.py`: Zero-dependency Python 3.11+ builder, content-addressed cache manager,
  and KVM boot verifier.
- `patches/` (optional): Sorted `*.patch` files applied cleanly before configuration.

## Shared Cache Layout

All downloads and compiled outputs live outside the repository under
`~/.cache/kest/kernel/` (override with `KEST_CACHE_DIR`):

```text
~/.cache/kest/kernel/
├── downloads/
│   └── linux-<version>.tar.xz     # Verified against kernel.lock SHA-256
├── .locks/                         # flock() locks for multi-worktree safety
└── <sha256>/
    ├── vmlinuz                     # Compressed bzImage
    ├── System.map                  # Crash symbolization map
    ├── .config                     # Resolved Kconfig
    ├── modules/                    # Installed loadable kernel modules
    └── meta.json                   # Version, hash, sizes, build metadata
```

The cache hash covers `kernel.lock`, `Kconfig.kest`, any `*.patch` files in `patches/`,
target architecture, required Kconfig audit rules, and builder schema version. Cache hits
verify `vmlinuz` SHA-256 and `.config` integrity and return in milliseconds with zero
recompilation.

## Usage

```sh
# Build (or reuse cache) and print summary
kernel/build.py

# Machine-readable JSON output for ./kest
kernel/build.py --json

# Print content-addressed cache hash or path to cached vmlinuz
kernel/build.py --print-hash
kernel/build.py --print-vmlinuz

# Force a clean rebuild into the cache
kernel/build.py --force

# Boot vmlinuz in KVM with a tiny static /init and verify <500ms handoff
kernel/build.py --verify-boot
```
