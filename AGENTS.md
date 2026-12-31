# Working on Kest

Read [README.md](README.md), [ARCHITECTURE.md](ARCHITECTURE.md), [ROADMAP.md](ROADMAP.md),
[CONTRIBUTING.md](CONTRIBUTING.md), and [docs/VERIFICATION.md](docs/VERIFICATION.md) before
making changes. Never alter core architecture or milestone ordering without a resolved
`needs-decision` issue.

## Non-Negotiable Invariants

- **PAL & `unsafe` boundary (`kest-pal`):** Only `crates/kest-pal` may use `libc`, `rustix`,
  `nix`, raw Linux syscalls/`ioctl`s, `/proc`, `/sys`, or audited `unsafe` (with adjacent
  `// SAFETY:` comments).
- **Strict Rust:** `#![deny(warnings)]`, `clippy::all = deny`, `[lints] workspace = true`,
  and strict dependency caps in `tools/kest/budgets.toml` (currently `0` third-party crates).
- **Crate contracts & LOC ratchets:** Every crate in `crates/<name>/` maintains a 1-page
  `CONTRACT.md` (<=80 lines) and stays within its declared LOC budget. No runtime shell scripts
  in `crates/`.
- **Declarative userland only:** All pinned upstream binary packages live in `packages/core.json`
  with SHA-256 + GPG verification — never bolt on external patch-stacks.
- **Zero silent skips:** Never swallow errors or retry flaky tests; fix the underlying cause.
- **Measured claims only:** Cite exact command, git revision, and numbers for any speed,
  memory, or size claim.

## Verification Commands

- `./kest check && ./kest check --self-test` (Tier 0)
- `SEED=42 ./kest sim` (Tier 1)
- `./kest test --all --skip-prereqs && ./kest look` (Tier 2)
- `./kest core test` (Reproducible Core 0.1 release & end-to-end KVM verification)
- `./kest image --profile kvm --verify-uefi --verify-install` (UEFI GPT & live `kest-install`)
- `./kest bench --runs 3` / `./kest profile boot --runs 3` (Tier 3)
- Require a fresh-context review before landing changes to `kernel/`, `packages/`, `kest-init`,
  `kest-store`, `kest-state`, `kest-cap`, `kest-pal`, `kest-installer`, or `tools/kest/`.
