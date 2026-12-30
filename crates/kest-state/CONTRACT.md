# `kest-state` Contract

## 1. Responsibility
Provides Kest's transactional, crash-consistent system state store with deterministic binary snapshots, alternating A/B slot durability, exclusive canonical-location writer leasing, and live prefix-filtered IPC subscriptions.

## 2. Public Interface & Invariants
- Public API:
  - Owned state types & wire bridges: `OwnedStateKey`, `OwnedStateValue`, `StateChange`, `StateSnapshot`, `validate_prefix`, `to_wire_entry`, `from_wire_entry`
  - Snapshot codec: `SNAPSHOT_MAGIC` (`b"KST1"`), `SNAPSHOT_VERSION`, `SNAPSHOT_FLAGS`, `SNAPSHOT_HEADER_LEN`, `SNAPSHOT_TRAILER_LEN`, `MAX_SNAPSHOT_ENTRIES`, `MAX_SNAPSHOT_BYTES`, `DecodedSnapshot`, `encode_snapshot`, `decode_snapshot`
  - Transactional store: `StateStore` (`open`, `open_readonly`, `is_read_only`, `path`, `slot_paths`, `reload`, `reconcile_durable`, `revision`, `updated_wall_ns`, `needs_reload`, `durability_confirmed`, `get`, `get_entry`, `list_prefix`, `len`, `is_empty`, `snapshot`, `begin`, `commit`, `subscribe`, `unsubscribe`, `subscriptions`, `subscriptions_mut`, `commit_and_notify`), `Transaction` (`base_revision`, `expect_revision`, `set`, `delete`, `get`, `is_empty`, `staged_len`)
  - Live subscriptions: `SubscriptionId`, `SubscriptionHub`, `StateChangeBatch`, `NotifyReport`, `STATE_UPDATE_EVENT_FLAGS`, `BATCH_MAGIC` (`b"KSB1"`), `BATCH_VERSION`, `BATCH_HEADER_LEN`, `encode_change_batch`, `decode_change_batch`, `encode_change_batch_frame`, `decode_change_batch_frame`
- Invariant 1 (PAL purity & zero `unsafe`): `#![forbid(unsafe_code)]`; all persistence, timestamps, and IPC cross `kest-pal` traits (`Storage`, `Clock`, `Ipc`) with zero `std::fs`, syscalls, `/proc`, or `/sys` access.
- Invariant 2 (Exclusive writer per canonical storage location): `StateStore::open` binds `Storage::canonical_location` and acquires an exclusive in-process lease (rejecting overlapping writers with `Error::AlreadyExists`, releasing on `Drop`); every mutating/reload call verifies the PAL resolves to the bound `canonical_location` (`Error::InvalidInput` on mismatch). Concurrent readers use `open_readonly`, `snapshot()`, or live subscriptions.
- Invariant 3 (A/B slot durability & strict recovery): Commits write versioned, CRC-32 protected, strictly sorted snapshots (`Revision(0)` strictly empty) via `write_atomic` to the inactive `<path>.a` / `<path>.b` slot. Single-slot corruption (bad bytes or `Error::CorruptFrame`) recovers from the valid slot; equal-revision slots with conflicting entries or corruption of all existing slots fail with `Error::CorruptFrame`.
- Invariant 4 (Durability barriers & transaction binding): Reopening any populated store (`revision > 0`) or encountering a failed `write_atomic` sets `durability_confirmed = false`; failed `reload()` sets `needs_reload = true` while preserving the last readable snapshot. Until `reconcile_durable` (`sync_file`) or a durable `write_atomic` succeeds, no-op commits cannot short-circuit and new commits sync the active slot first. Every `Transaction` binds `(store_id, generation)` to reject cross-store commits (`InvalidInput`) and rollback revision-reuse (`AlreadyExists`).
- Invariant 5 (Lexical prefixes, unique channels & subscriber resync): `list_prefix` and `subscribe` use lexicographic `starts_with` (`"net"` matches `"net.eth0"` and `"net_debug"`; use `"net."` for dot-delimited namespaces). At most one active subscription per `ChannelId` is permitted (`Error::AlreadyExists` on duplicate). Deltas ship strictly after durable commit as `FrameKind::Event` (`STATE_UPDATE_EVENT_FLAGS`) frames with per-subscriber monotonic `seq` and `(chunk_index, chunk_total)`; recovery/rollback/reload/unnotified commits bump all subscriber `seq` counters so any `seq` gap or incomplete chunk set signals `snapshot()` resync. Slow/errored/closed peers never fail a committed transaction; `BrokenPipe`/`NotFound` peers are pruned.

## 3. Allowed Dependencies & PAL Traits Used
- Internal crates: `kest-proto`, `kest-pal`
- Third-party crates: none
- PAL traits: `Storage`, `Clock`, `Ipc`

## 4. Explicit Non-Goals
- Direct filesystem I/O, OS syscalls, `libc`/`rustix`/`nix`, or `/proc` and `/sys` access (owned by `kest-pal`).
- Cross-process lock files, async runtimes, threads, or third-party serialization crates.
- Service supervision (`kest-init`), capability brokering (`kest-cap`), or OS image updates (`kest-store`).

## 5. LOC Budget
LOC budget: 2000
