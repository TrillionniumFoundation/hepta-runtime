# Darwin publication contract and implementation proof obligations

## Exclusive publication is the required operation

The owners publish a fresh immutable destination. Linux's existing
`RENAME_NOREPLACE` and Apple's `RENAME_EXCL` implement the required single
namespace transition: at the atomic operation, an existing destination causes
failure and is not replaced. Concurrent existence checks followed by ordinary
rename cannot provide this guarantee. `RENAME_SWAP` solves a different operation
and is unnecessary for the present owners.

Apple documents `RENAME_EXCL` only for filesystems supporting the corresponding
volume capability; unsupported flags fail with `ENOTSUP`, and source and
destination must be on the same filesystem. The helper returns those errors.
It neither assumes support from the OS name nor silently substitutes weaker
publication. The actual qualification checks this APFS volume.

`renameatx_np` interprets relative names against the supplied source and target
directory descriptors. The wrapper passes the caller's descriptors unchanged.
The guard journal uses retained directory descriptors. The artifact/cohort
callers retain their earlier `AT_FDCWD` path semantics, with Darwin's own constant
(-2 in the probe). A Linux integer must never be copied into a Darwin ABI.

## Persistence and incomplete acknowledgment

The unchanged owners write private temporary files, sync their data, publish
without replacement, and sync the containing directory before recording durable
completion. Directory stage publication also waits for its member and stage
barriers. If an error occurs after rename but before acknowledgment, the
destination may exist. Recovery authenticates the retained result; it does not
infer that an unsuccessful call left no artifact.

The checked Rust standard-library source calls `F_FULLFSYNC` for Apple
`File::sync_all` and `sync_data`. Apple's documentation distinguishes this device
flush from plain `fsync` and from `F_BARRIERFSYNC`, which only orders I/O. No
fallback is added here. Both file and directory calls were exercised on the real
APFS volume, including parent sync after rename. These successful calls and
process-kill tests do not prove survival of a real power interruption.

## Darwin's effective privacy differs from BSD modes alone

Apple's File System Programming Guide describes ACL entries being evaluated
before remaining permissions fall back to BSD bits. The kernel copies applicable
inheritance entries at object creation. A 0600 mode cannot be treated as a mask
that cancels an existing ACL grant. The qualification reproduces that difference
with explicit and inherited ACEs on disposable objects.

The conservative new profile requires *no extended ACL property* on an already
owner/mode-qualified private inode, and rejects a volume with
`MNT_IGNORE_OWNERSHIP`. It does not try to reason about arbitrary ordered allow,
deny, inherited or principal-specific ACEs. It does not modify permissions to
force admission, and it does not apply the extra rule to previously public
checkpoint input reads.

The query uses public LibSystem `filesec_init`, `fstatx_np`,
`filesec_query_property(FILESEC_ACL, ...)` and `filesec_free`. The successful
property query distinguishes absence from API failure. Apple Libc's implementation
can leave stale errno after successful `fstatx_np`, so errno is not inspected on a
successful result. A nonzero presence value is rejected; APFS returned 32 for a
present property, so testing equality to 1 would be incorrect.

This avoids two unsafe assumptions about older ACL APIs: a valid object without
an ACL can produce NULL/ENOENT from `acl_get_fd_np`, and Darwin's
`acl_get_entry` returns 0 for an entry and -1/EINVAL at the end instead of the
commonly assumed POSIX 1/0 convention. The source links in
`official_acl_sources.json` are pinned to the actual Apple Libc commit examined.

The opaque filesec allocation has RAII ownership. Every error is captured before
destruction can change errno, every allocation is released, and the full relevant
metadata is compared before and after the query. Metadata includes device/inode,
mode, owner/group, link count, length, mtime and ctime with nanosecond fields.
`fstatfs` and all security-query errors fail closed.

The installed public SDK was preprocessed for both ABI targets. arm64 uses
`fstatx_np`; x86_64 uses `fstatx_np$INODE64`. The implementation's conditional link
name follows this distinction. arm64 C/Rust `stat` sizes were also checked. The
x86_64 evidence is preprocessing, not runtime execution.

## Descriptor lifetime, lock identity, and cancellation

The synchronous helper accepts `&File`. Async callers duplicate a Tokio file,
convert it to an owned standard file, and move that owner into `spawn_blocking`.
They do not retain only a `RawFd`, which could be closed and reused after
cancellation. Private REA reads already own the standard file within their
blocking closure, and guard-journal operations are already synchronous.

The artifact flock path originally reopened a root after a prior path check.
Darwin qualification now checks that *final* descriptor before waiting, and
again after acquisition. The post-lock check additionally opens the current root
without following its final component and compares identity and privacy. This
closes the identified admission interval without claiming that the old
path-based owner has become fully descriptor-confined.

Cohort cancellation retains the original effect admission guard and store lock
through the actual mutation. Its real cancellation test remains enabled. On
Darwin its fixture must use the physical temporary root because `/var` can be a
symlink. Changing the test's spelling of that same directory leaves the owner
fence's strict component walk intact.

## Evidence identity

The cohort implementation digest adds the helper and private-reader source;
the guard journal's source inventory adds the helper. Existing request identity,
full-source and expected-element digests, byte quotas, member budgets, update
norms, retained outcome verification and restoration checks remain active.
Current source mapping is refreshed independently of historical evidence.

The standalone protocol is a primitive and failure harness, not a replacement
owner. It imports the exact helper but has its own synthetic storage state
machine. Actual owners are tested separately. In particular, guard-journal
recovery never upgrades a killed evaluation to verified acceptance merely from
the standalone harness's storage-replay result.

## Primary sources

- [Apple XNU rename manual, pinned](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/man/man2/rename.2)
- [Apple XNU fcntl manual, pinned](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/man/man2/fcntl.2)
- [Apple XNU fsync manual, pinned](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/man/man2/fsync.2)
- [Rust Unix filesystem implementation](https://doc.rust-lang.org/src/std/sys/fs/unix.rs.html)
- [Apple File System Details](https://developer.apple.com/library/archive/documentation/FileManagement/Conceptual/FileSystemProgrammingGuide/FileSystemDetails/FileSystemDetails.html)
- [Apple permissions and ignored ownership](https://developer.apple.com/library/archive/documentation/Security/Conceptual/AuthenticationAndAuthorizationGuide/Permissions/Permissions.html)
- [Apple Libc filesec property implementation, pinned](https://github.com/apple-oss-distributions/Libc/blob/71bbe350ab79eef58113991d817ccc6165061a64/gen/filesec.c)
- [Apple Libc statx implementation, pinned](https://github.com/apple-oss-distributions/Libc/blob/71bbe350ab79eef58113991d817ccc6165061a64/sys/statx_np.c)
