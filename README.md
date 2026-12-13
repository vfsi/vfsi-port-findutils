# findutils

[![Crates.io](https://img.shields.io/crates/v/findutils.svg)](https://crates.io/crates/findutils)
[![Discord](https://img.shields.io/badge/discord-join-7289DA.svg?logo=discord&longCache=true&style=flat)](https://discord.gg/wQVJbvJ)
[![License](http://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/uutils/findutils/blob/main/LICENSE)
[![dependency status](https://deps.rs/repo/github/uutils/findutils/status.svg)](https://deps.rs/repo/github/uutils/findutils)
[![codecov](https://codecov.io/gh/uutils/findutils/branch/master/graph/badge.svg)](https://codecov.io/gh/uutils/findutils)

Rust implementation of [GNU findutils](https://www.gnu.org/software/findutils/): `xargs`, `find`, `locate` and `updatedb`.
The goal is to be a full drop-in replacement of the original commands.

At a terminal, `find` underlines the argument at fault in expression errors; see
[Extensions](docs/src/extensions.md#rich-expression-diagnostics).

## Run the GNU testsuite on rust/findutils:

```
bash util/build-gnu.sh

# To run a specific test:
bash util/build-gnu.sh tests/misc/help-version.sh
```

## Comparing with GNU

![Evolution over time - GNU testsuite](https://github.com/uutils/findutils-tracking/blob/main/gnu-results.svg?raw=true)
![Evolution over time - BFS testsuite](https://github.com/uutils/findutils-tracking/blob/main/bfs-results.svg?raw=true)

## Build/run with BFS

[bfs](https://github.com/tavianator/bfs) is a variant of the UNIX find command that operates breadth-first rather than depth-first.

```
bash util/build-bfs.sh

# To run a specific test:
bash util/build-bfs.sh posix/basic
```

For more details, see https://github.com/uutils/findutils-tracking/

## VFSI Port

This repository is the VFSI application port of
[`uutils/findutils`](https://github.com/uutils/findutils), maintained under
`vfsi/vfsi-port-findutils` on the `vfsi` integration branch. It adds an opt-in
vectorized traversal for `find` that talks to an NFSv4 server through the
high-level [`vnfs`](https://crates.io/crates/vnfs) API instead of issuing one kernel
`lstat` per entry. File attributes are returned in the `READDIR` replies, so a
metadata-heavy walk makes far fewer round trips.

At runtime, the `VNFS_IMPL` environment variable selects the backend:

- unset — the standard `std::fs`/`walkdir` traversal (default);
- `dummy` — the local filesystem through the VFSI API;
- `nfs` — the NFS server hosting the search root.

Only the default `-P` mode (do not follow symlinks) and searches without `-x`
use the VFSI path. Expressions with `-delete`, external commands (`-exec`,
`-execdir`, `-ok`, or `-okdir`), or file output (`-fprint`, `-fprint0`,
`-fprintf`, or `-fls`) use the standard traversal because these actions
can change metadata after it has been fetched. Access-time predicates and
format directives use the standard traversal because reading a directory
or link can change its access time. Birth-time comparisons also use native
metadata. Searches that need stat fields affected by writes likewise use
standard traversal when an output stream can write to a regular file,
including stderr diagnostics. Mount discovery inherits
the supported mount security, version, port and export root. Unsupported modes
or failed connection setup use the standard traversal. During matching,
unreadable or vanished child directories are reported and readable siblings
continue with a failure status. Terminal filesystem and transport errors
stop traversal. Matching is never replayed through the standard walker.

Traversal is incremental between directories. `-prune` avoids listing the
pruned directory, and `-quit` stops without fetching the remaining tree.
VFSI shares one staging budget between pending siblings and the directory
being read. Visiting an entry releases its share of the budget. A directory
that cannot fit uses the standard walker for its descendants without repeating
earlier matches. The standard walker buffers siblings when `-sorted` requires
sorting.
Name/path/type-only expressions request minimal metadata; unknown matchers
conservatively request the supported stat fields. If a server cannot supply
a requested UID or GID, the matcher reads the kernel ID when it needs it.

Build and run with the feature enabled:

```
cargo build --release --features vnfs
VNFS_IMPL=nfs target/release/find /path/on/nfs -type f
```

Maturity: experimental. This development branch needs the sibling `../vnfs`
checkout with `VfsiExt::read_dir_with_cursors`. The `port-review46` branch
uses the published vnfs 0.0.46 crate.
