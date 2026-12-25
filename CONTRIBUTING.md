# Contributing to Kest

Start with the [engineering principles](PRINCIPLES.md) and the
[build and test instructions](README.md). Pick one change that a reviewer
can verify independently. You can open a pull request directly.

## Try the tools in a small checkout

For tooling work, you can run the [host checks](README.md#check-the-development-tools)
with only the top-level files and `tools/kest`.

```sh
git clone --filter=blob:none --depth 1 --sparse https://github.com/kest-os/kest.git
cd kest
git sparse-checkout set tools/kest
./kest check
```

Run `git sparse-checkout disable` to fetch the rest of the source before
building the OS. This clone starts with one commit. Use
`git fetch --unshallow origin` for the history back through FreeBSD.

## Work on a branch

```sh
git switch -c my-change main
```

For independent tasks, use separate worktrees. Each has its own object disk,
verified image and logs. Only the reference image is shared.

```sh
git worktree add -b another-change ../another-change main
```

Keep the diff focused. Follow the conventions of the surrounding code.
Preserve copyright notices and keep unrelated FreeBSD updates separate.
Document changed behavior and add a test that exercises it.

## Open a pull request against main

Explain the problem, the decision behind the change and the risks.
Include a command a reviewer can run and the result you observed.
For a fix, demonstrate the failure before and success after. For performance
claims, include the revisions, machine, workload and variation across runs.

Run `./kest check` and review the diff against the base branch.
Leave the merge to a maintainer.
Squash ordinary changes into one meaningful commit. Preserve the original
commits when merging upstream history.

Kest and FreeBSD are separate projects. To contribute directly to FreeBSD,
follow [FreeBSD's contribution guidelines](https://github.com/freebsd/freebsd-src/blob/main/CONTRIBUTING.md).
