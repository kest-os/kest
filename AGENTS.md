# Working on Kest

Read [PRINCIPLES.md](PRINCIPLES.md) and [CONTRIBUTING.md](CONTRIBUTING.md).
[README.md](README.md) documents the commands and the FreeBSD baseline.

- Start with the smallest test that can distinguish the two behaviors.
- The `kest` script dispatches to `tools/kest/`. The host runs Python and
  QEMU. Only the disposable FreeBSD builder runs `tools/kest/build.sh`.
- `./kest try bin/cat` builds one directory and runs its tests on the
  FreeBSD release VM. Other components still come from the release.
- `./kest test` runs the last verified disk. Rebuild after edits, including
  edits to installed tests. Report what actually ran and what you skipped.
- Keep changes to imported code narrow enough to review against FreeBSD.

## Code Review Rules

- Flag checks that can pass with a stale disk, unmatched test or failed guest.
- Flag paths where a failed build can replace a verified image.
- Flag writes to host devices or shared images from the VM tooling.
