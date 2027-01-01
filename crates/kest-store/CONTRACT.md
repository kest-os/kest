# `kest-store` Contract

## 1. Responsibility
Manages Kest's immutable A/B base OS image lifecycle (atomic staging, trial boot budgets, automatic rollback, read-only EROFS mounting) and persistent `/data` durability (`/data/home` <= 1s flush window and content-addressed `/data/store` integrity).

## 2. Public Interface & Invariants
- Public API:
  - Pure-Rust SHA-256: `SHA256_LEN`, `SHA256_HEX_LEN`, `MAX_SHA256_BYTES`, `Digest`, `Sha256`, `sha256`, `sha256_digest`
  - A/B codec & types: `AB_MAGIC` (`b"KAB1"`), `AB_VERSION`, `AB_FLAGS`, `AB_RECORD_LEN`, `MAX_TRIAL_TRIES`, `GENERATION_HEADROOM`, `Slot`, `SlotStatus`, `SlotMeta`, `AbState`, `BootDecision`, `encode_ab_state`, `decode_ab_state`, `slot_image_path`, `mount_system_ro`
  - A/B store: `AbStore` (`open(pal, meta_path, image_prefix)`, `meta_path`, `meta_slot_paths`, `image_prefix`, `image_slot_paths`, `image_slot_path`, `state`, `generation`, `active_healthy`, `pending_trial`, `slot_meta`, `durability_confirmed`, `needs_reload`, `reload`, `reconcile_durable`, `init_healthy`, `stage_update`, `activate_trial`, `select_boot_slot`, `mark_boot_healthy`, `mount_system_ro`)
  - Persistent `/data` manager: `DEFAULT_DATA_ROOT`, `MAX_FLUSH_INTERVAL_NS`, `GcReport`, `DataStore` (`open(pal, data_root, flush_interval_ns)`, `open_default(pal)`, `root`, `home_dir`, `state_dir`, `store_dir`, `flush_interval_ns`, `dirty_count`, `reset_dirty`, `blob_path`, `write_home_atomic`, `write_home_buffered`, `tick_flush`, `flush_now`, `read_home`, `remove_home`, `list_home`, `put_blob`, `get_blob_verified`, `list_blobs`, `sweep_blobs`)
- Invariant 1 (PAL purity & zero `unsafe`): `#![forbid(unsafe_code)]`; zero third-party crates; all storage, mount, and clock operations cross `kest-pal` traits (`Storage`, `Clock`) with zero `std::fs`, syscalls, `/proc`, or `/sys` access.
- Invariant 2 (Exclusive canonical ownership & dual-slot write-ahead staging): `AbStore::open` binds `meta.a`, `meta.b`, `img.a`, `img.b` via `Storage::canonical_location`, rejects any overlap (`InvalidInput`), acquires atomic in-process leases on all four (`AlreadyExists`), and verifies all four on every call. `stage_update` targets `active_healthy.other()`, invalidates prior `Staged`/`Healthy` metadata and durably mirrors BOTH metadata slots BEFORE writing image bytes (preventing single-record corruption from resurrecting stale metadata), verifies SHA-256 (`CorruptFrame`), and commits `write_atomic` + `sync_fs` before `SlotStatus::Staged`.
- Invariant 3 (Bounded trials, dual-slot decrement & conservative rollback): `activate_trial` enforces `max_tries in 1..=5` and generation headroom (`<= u64::MAX - 16`); `select_boot_slot` persists decrements and rollbacks to BOTH metadata slots so single-record corruption cannot resurrect trial tries, and rolls back conservatively if either slot is degraded during a trial. `mark_boot_healthy` promotes a trial slot only after `select_boot_slot` sets persisted `trial_booted = true`.
- Invariant 4 (Strict recovery & durability barriers): `KAB1` validates CRC-32, exact length, and cross-slot invariants (`CorruptFrame`). Equal-generation conflicts and total corruption fail with `CorruptFrame`. Populated `open()` and every `reload()` clear `durability_confirmed = false`; only `reconcile_durable` or a durable persistence barrier confirms it.
- Invariant 5 (PAL-bound `/data` durability & verified blobs): `DataStore` binds its PAL via `canonical_location` (checked on every call before mutating state), rejects traversal/NUL/leading slashes, enforces `flush_interval_ns <= 1s`, clears dirty entries only after `sync_file` + `sync_fs` succeed (pruning vanished `NotFound` entries and clearing dirty state on `PowerCut`), calls `sync_file` on `put_blob` dedup hits, and rejects blob bitrot with `Error::CorruptFrame`.

## 3. Allowed Dependencies & PAL Traits Used
- Internal crates: `kest-proto`, `kest-pal`
- Third-party crates: none
- PAL traits: `Storage`, `Clock`

## 4. Explicit Non-Goals
- Direct filesystem I/O, OS syscalls, `libc`/`rustix`/`nix`, or `/proc` and `/sys` access (owned by `kest-pal`).
- Network update transport, signature PKI management, dm-verity kernel ioctls, or app sandboxing (`kest-cap`, `kest-apps`).
- Transactional key-value system settings (`kest-state`) or PID 1 supervision policy (`kest-init`).

## 5. LOC Budget
LOC budget: 2000
