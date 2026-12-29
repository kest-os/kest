# Working on Kest

Read [README.md](README.md), [ARCHITECTURE.md](ARCHITECTURE.md), [ROADMAP.md](ROADMAP.md),
[CONTRIBUTING.md](CONTRIBUTING.md), and [docs/VERIFICATION.md](docs/VERIFICATION.md) before
making changes. Never alter core architecture or roadmap ordering without a resolved
`needs-decision` issue.

## Non-Negotiable Invariants

- **PAL boundary (`kest-pal`):** Only `crates/kest-pal` may use `libc`, `rustix`, `nix`,
  raw Linux syscalls/`ioctl`s, or `/proc` and `/sys`.
- **Strict Rust:** `#![deny(warnings)]`, `clippy::all = deny`, `[lints] workspace = true`,
  strict dependency caps in `tools/kest/budgets.toml`, and audited `unsafe` with adjacent
  `// SAFETY:` comments only in allowlisted modules.
- **Crate contracts & LOC ratchets:** Every crate in `crates/<name>/` must maintain a
  1-page `CONTRACT.md` and stay within its declared LOC budget. No runtime shell scripts
  in `crates/`.
- **Zero silent skips:** When adding or editing a check, verify it fails on a planted
  violation first. Never swallow errors or retry flaky tests.
- **Measured claims only:** Cite exact command, git revision, and numbers for any speed,
  memory, or size claim.
- **Zero global conflict files:** Keep contracts, tests, visual scenes, and benchmarks
  scoped to each crate.

## Queue & Verification Commands

- Claim one unblocked issue per crate/area in the active phase via `./kest work next` /
  `./kest work claim <id>`, and close via `Closes #<id>` on merge.
- Run the verification ladder before landing:
  - `./kest check` (Tier 0, <2s)
  - `./kest sim` (Tier 1, <5s)
  - `./kest test` / `./kest look` (Tier 2, <15s)
  - `./kest bench` / `./kest profile` (Tier 3, when changing performance-sensitive code)
- Require a fresh-context review before landing changes to `kernel/`, `kest-init`,
  `kest-store`, `kest-state`, `kest-cap`, `kest-pal`, or `tools/kest/`.
