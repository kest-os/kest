# `kest-apps` Contract

## 1. Responsibility
Manages Kest's content-addressed third-party Linux applications and native `kest dev` developer workspaces: deduplicated `/data/store` installation, SHA-256 bitrot verification, least-privilege `kest-cap` sandboxed launching, and atomic persistence surviving A/B `/system` updates.

## 2. Public Interface & Invariants
- Public API:
  - Manifest & codec (`manifest`): `MANIFEST_MAGIC` (`b"KAM1"`), `INDEX_MAGIC` (`b"KAI1"`), `AppKind` (`Desktop`, `DevWorkspace`), `AppPermissions`, `LayerEntry`, `AppManifest`, `AppInstallSpec`, `encode_manifest`, `decode_manifest`, `validate_app_id`, `validate_version`
  - Sandbox policy builder (`sandbox`): `DEFAULT_APP_UID_BASE`, `build_app_profile`, `app_profile_dir`
  - Manager (`manager`): `AppBundleFile`, `InstalledApp`, `LaunchResult`, `GcReport`, `AppManager` (`open`, `install`, `uninstall`, `list`, `get`, `verify_app`, `referenced_blobs`, `prune_except`, `collect_garbage`, `launch`, `launch_dev_workspace`, `publish_state`, `index_path`)
  - OpenPGP v4 verifier (`pgp`): `Keyring`, `PublicKey`, `SignaturePacket`, `VerifiedSignature`, `Sha512`, `verify_ed25519`, `verify_rsa_pkcs1v15` (pure-Rust Ed25519 + RSA-2048/4096 PKCS#1 v1.5 over SHA-256/SHA-512)
  - Arch repository client (`repo`): `RepoSource`, `RepoPackage`, `RepoIndex`, `RepoTransport`, `MemoryTransport`, `RepoCache`, `parse_arch_db_tar`, `parse_arch_desc`, `verify_repo_db`, `search_packages`, `encode_repo_index`, `decode_repo_index`
  - Online package importer (`pkg`): `resolve_dependencies`, `verify_package_archive`, `extract_arch_pkg_tar`, `parse_elf64_needed`, `audit_elf_closure`, `import_online_package` (pure-Rust dependency resolution, ELF64 `DT_NEEDED` auditing, and content-addressed store staging)
- Invariant 1 (Pure safe Rust & PAL purity): `#![forbid(unsafe_code)]`; zero third-party crates; zero `libc`/`rustix`/`nix`, raw syscalls, `/proc`, `/sys`, `std::fs`, or `std::time::Instant`: all storage, process, and clock calls cross `kest-pal` / `kest-store` / `kest-cap`.
- Invariant 2 (Content-addressed deduplication & bitrot rejection): Every app layer is stored via `DataStore::put_blob` under `<data_root>/store/sha256/<hex>`; identical layers across apps deduplicate to one blob, and `verify_app` / `launch` verify SHA-256 digests via `DataStore::get_blob_verified`, rejecting corruption with `Error::CorruptFrame`.
- Invariant 3 (Least-privilege sandboxing & no ambient root): Desktop apps receive non-zero `(uid, gid)`, `WritePath` scoped strictly to `<data_root>/home/.apps/<id>` (never `<data_root>/home/.ssh` or `/`), `ProcessSpawn` + `ReadPath` on their verified store layers, and optional Wayland/GPU/audio/network grants; `kest dev` workspaces grant explicit project-tree access.
- Invariant 4 (Atomic persistence across A/B updates): The installed-app index is CRC-32 checksummed and committed via `Storage::write_atomic` inside `<data_root>/state/apps.idx`, surviving `/system` A/B updates and sudden power cuts intact.

## 3. Allowed Dependencies & PAL Traits Used
- Internal crates: `kest-proto`, `kest-pal`, `kest-state`, `kest-store`, `kest-cap`
- Third-party crates: none (`0` direct, `0` transitive)
- PAL traits: `Clock`, `Storage`, `Process`

## 4. Explicit Non-Goals
- Direct Linux syscalls, Landlock/seccomp implementation, or container image OCI HTTP transport (owned by `kest-pal` / `kest-cap` / `kest-net`).
- Package-distro shared-library trees in `/system` or desktop launcher UI.

## 5. LOC Budget
LOC budget: 4250
