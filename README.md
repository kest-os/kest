# Kest

Kest is a general-purpose operating system starting from FreeBSD.
Read the [engineering principles](PRINCIPLES.md) before your first change.

## Check the development tools

```sh
./kest check
```

This is the fast pull request check. It exercises the build and test tools
on the host with temporary files and a simulated serial console. It needs
Git, GNU tar, Python 3.11+ and pexpect. It runs offline without KVM, an OS
image or a build cache. For OS changes, also build and run the relevant
guest tests below.

## Boot the reference system

Use an amd64 Linux host with access to `/dev/kvm`. Install QEMU, x86_64 OVMF,
curl, xz and sha256sum. On Ubuntu 24.04 and Debian 13, this command also
installs the tools for the host checks.

```sh
sudo apt-get install curl git ovmf python3-pexpect qemu-system-x86 xz-utils
```

Kest looks for combined firmware at `/usr/share/edk2/x64/OVMF.4m.fd`,
then `/usr/share/ovmf/OVMF.fd`. To use another image, set `OVMF` to its
absolute path.

```sh
./kest run
```

The first run downloads the [FreeBSD 15.2-RELEASE amd64 UFS image](https://download.freebsd.org/releases/VM-IMAGES/15.2-RELEASE/amd64/Latest/)
and verifies its [published SHA-256](https://download.freebsd.org/releases/VM-IMAGES/15.2-RELEASE/amd64/Latest/CHECKSUM.SHA256)
before extracting it to `${XDG_CACHE_HOME:-$HOME/.cache}/kest/`.
The VM uses two virtual CPUs, 2 GiB of RAM, a serial console and no network.

Log in as `root` at the serial prompt. Run `uname -a` to check the revision
and `mount -p` to see the UFS root. Run `poweroff` to quit.
Each launch discards the previous session's writes. To download a fresh
copy, remove `FreeBSD-15.2-RELEASE-amd64-ufs.qcow2` from the cache and run
`./kest run` again.

## Try a userland edit

With a full checkout and the tools above, you can test a small change
before building the OS. For example, edit `bin/cat/cat.c` or a test under
`bin/cat/tests`, then run one of these commands.

```sh
./kest try bin/cat
./kest try bin/cat cat_test:align
./kest try tests/sys/kern/pipe pipe_kqueue_test
```

`try` boots the FreeBSD release image with two CPUs and 4 GiB of RAM. It
copies the working tree into the VM, builds and installs one directory,
then runs the tests it installed. The VM hides the release’s tests for
that directory. Filters name programs or cases within the suite. See
`.cache/kest/try.log` for the session. All guest writes are discarded.

Use this for directories that build on their own and install tests under
the matching path in `/usr/tests` (drop a leading `tests/`). The kernel,
headers, libraries and other programs come from the release. For changes
that depend on rebuilding those too, use `./kest build && ./kest test`.

## Build and boot the working tree

Use the same Linux host with Git, GNU tar, GNU coreutils, Python 3 and its
`pexpect` package. Allow about 30 GiB of free space for a first build on a
filesystem that supports sparse files.

```sh
./kest build && ./kest run .cache/kest/system.raw
```

The builder boots a disposable copy of the reference image without networking.
It extracts a fresh source tree into `tmpfs` inside the VM, including local
edits and non-ignored new files. FreeBSD builds userland and the GENERIC
kernel and installs both on a fresh disk. Kest boots that disk alone, verifies
the UFS root and compares the kernel hash with the one recorded at install time.
Only a successful build and boot replace `.cache/kest/system.raw`.
Find both serial sessions in `.cache/kest/build.log`.

To compare successful full builds of the same source, look for
`Installed files SHA-256` in CI or in `.cache/kest/build.log` before
the next build overwrites it. Before first boot, FreeBSD’s `mtree`
records paths, content hashes, file types, user and group IDs, modes,
flags, link counts and symlink targets on the root and EFI partitions.
It omits timestamps, ACLs, extended attributes, disk identifiers and
filesystem layout. The two `Kernel SHA-256` lines in the terminal show
the kernel hashes at installation and after boot.

Each build job gets one virtual CPU and 1 GiB of RAM, plus 2 GiB for the VM.
The default uses up to 16 jobs based on host CPU and memory. Use
`JOBS=4 ./kest build` to run with four CPUs and 6 GiB of RAM.

Run `./kest build` again after edits. FreeBSD reuses objects in
`.cache/kest/work.raw` based on timestamps. Kest checks each file’s Linux
change time since the start of the last verified build. Files edited during
or after that build get fresh modification times in the archive, even when
an editor preserved the original timestamps on the host. Moving a directory
can leave its files’ change times untouched. Kest tracks directory identities
in `.cache/kest/directories.json` so replacing a directory refreshes its files.

Until the first successful build, Kest counts from the creation of the
empty object disk so a retry after a compiler error can reuse completed
work. If you have an older object disk without directory history, expect
the first full build to refresh all inputs.

For a clean build, remove `.cache/kest/work.raw` while the builder is
stopped. Do this if the builder reports an unclean object disk after an
interruption. Filesystem repair can leave partial objects in the cache.
The last verified `system.raw` stays available throughout a clean rebuild.

To boot another amd64 UEFI raw disk with a serial console, pass its path
to `./kest run`. Guest writes are discarded on exit.

### Rebuild just the kernel

After a successful `./kest build`, use this command for kernel and module edits.

```sh
./kest build kernel
```

Kest runs `buildkernel` with the cached toolchain, then `installkernel` on a
copy of the last verified disk. It runs the same boot and hash checks before
replacing the disk. Use `./kest build` for changes that also require a new
toolchain, userland or EFI loader. A full build still checks for edits
since the previous full build, even if you rebuilt the kernel in between.

## Run focused tests

`./kest test` boots the last verified `.cache/kest/system.raw` with disposable
writes. It runs FreeBSD’s Kyua tests installed on that disk. Rebuild first
to test local edits. Use a full `./kest build` to update tests on that disk.

```sh
./kest test
./kest test --list sys/kern/pipe
./kest test sys/kern/pipe/pipe_kqueue_test:pipe_kqueue__closed_write_end
./kest test bin/cat sys/kern/pipe/pipe_ino_test
```

Without filters, Kest selects `bin/cat` and `sys/kern/pipe/pipe_kqueue_test`.
Use `--list` to see the selected cases. Each filter names a directory,
program or `program:case` relative to `/usr/tests`.

A failed or broken test, an unmatched filter or a VM error returns a nonzero
exit status. Kyua reports skips separately. The terminal shows failures and
their output. The latest serial session is in `.cache/kest/test.log`.

Automated sessions check that FreeBSD reports a successful disk sync
before `Rebooting...` in the serial log. QEMU exits on the reboot request.
If the console closes early, the terminal shows its last lines and the log
path. A guest command failure reports the command’s exit status. Save the
log before rerunning the same command.

## Reproduce system CI

The Verify workflow tries `bin/cat` on the release VM, then builds and
boots the proposed merge for ready pull requests.
Drafts and changes limited to top-level Markdown or the PR template skip
this build. You can also run Verify manually for a branch.

To test a PR locally, replace `123` with its number. Compare the fetched
commit with the SHA in the Actions run. Either branch may have moved.

```sh
git fetch origin refs/pull/123/merge
git rev-parse FETCH_HEAD
git worktree add --detach ../kest-verify FETCH_HEAD
cd ../kest-verify
./kest try bin/cat && ./kest build && ./kest test
```

Use `HEAD` instead of `FETCH_HEAD` to verify your own commit. A new worktree
shares the reference download but starts with no objects or installed disk.
Inspect the logs under `.cache/kest/` before removing the worktree with
`git worktree remove ../kest-verify` from the original tree.

## Source baseline

The Kest branch starts at [FreeBSD releng/15.2, commit `188a89823921`](https://github.com/freebsd/freebsd-src/commit/188a89823921121b43c933fdee8060a1775d8dab)
(`release/15.2.0`). Run `git diff 188a89823921 HEAD` to see what Kest changed.

FreeBSD Source:
---------------
This is the top level of the FreeBSD source directory.

FreeBSD is an operating system used to power modern servers, desktops, and embedded platforms.
A large community has continually developed it for more than thirty years.
Its advanced networking, security, and storage features have made FreeBSD the platform of choice for many of the busiest web sites and most pervasive embedded networking and storage devices.

For copyright information, please see [the file COPYRIGHT](COPYRIGHT) in this directory.
Additional copyright information also exists for some sources in this tree - please see the specific source directories for more information.

The Makefile in this directory supports a number of targets for building components (or all) of the FreeBSD source tree.
See build(7), config(8), [FreeBSD handbook on building userland](https://docs.freebsd.org/en/books/handbook/cutting-edge/#makeworld), and [Handbook for kernels](https://docs.freebsd.org/en/books/handbook/kernelconfig/) for more information, including setting make(1) variables.

For information on the CPU architectures and platforms supported by FreeBSD, see the [FreeBSD
website's Platforms page](https://www.freebsd.org/platforms/).

For official FreeBSD bootable images, see the [release page](https://download.freebsd.org/ftp/releases/ISO-IMAGES/).

Source Roadmap:
---------------
| Directory | Description |
| --------- | ----------- |
| bin | System/user commands. |
| cddl | Source code for third-party software under the Common Development and Distribution License. |
| contrib | Source code for third-party software. |
| crypto | Source code for cryptographic libraries and commands (see [crypto/README](crypto/README)). |
| etc | Template files for /etc. |
| gnu | Source code for third-party software under the GNU General Public License (GPL) or Lesser General Public License (LGPL). Please see [gnu/COPYING](gnu/COPYING) and [gnu/COPYING.LIB](gnu/COPYING.LIB) for more information. |
| include | System include files. |
| kerberos5 | Build system for Kerberos 5 (Heimdal). |
| krb5 | Build system for Kerberos 5 (MIT). |
| lib | System libraries. |
| libexec | System commands intended to be executed by other commands or daemons. |
| packages | Base system packages. |
| release | Makefiles and scripts used for building releases and VM images. |
| rescue | Build system for statically linked /rescue commands. |
| sbin | System commands. |
| secure | Build system for cryptographic libraries and commands (excluding Kerberos). |
| share | Shared resources. |
| stand | Boot loader sources. |
| sys | Kernel sources (see [sys/README.md](sys/README.md)). |
| targets | Support for experimental `DIRDEPS_BUILD` |
| tests | Tests which can be run by Kyua.  See [tests/README](tests/README) for additional information. |
| tools | Ancillary utilities and tests (not included in the build). |
| usr.bin | User commands. |
| usr.sbin | System administration commands. |

For information on synchronizing your source tree with one or more of the FreeBSD Project's development branches, please see [FreeBSD Handbook](https://docs.freebsd.org/en/books/handbook/cutting-edge/#current-stable).
