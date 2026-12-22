# Native retirement job-entry identity and parent sync

This development component executes the original retirement owner's two job
directory functions through HIA policy and four Linux x86-64 syscalls. HIA
controls frame admission, the state machine, identity decisions, retry decisions,
and terminal outcomes. The fixed assembly boundary only marshals `fstat`,
`newfstatat`, `geteuid`, and `fsync` and reports their raw kernel results.

The original selected functions are retained in `reference_functions.py`.
`author_job_entry.py` rejects a supplied Runtime helper if those functions differ.
The qualified helper includes the current launcher closure and four retained
fence tuples; its full bytes remain bound in the composition and build receipt.

## Private ABI

The caller lends three disjoint, valid buffers: 224 source bytes, 64 output bytes,
and 768 workspace bytes. It retains ownership of the parent and job descriptors.
The source must remain unchanged during execution. The assembly entry initializes
workspace only after the HIA ABI extents are satisfied. Other extents return 5
without issuing syscalls or changing output/workspace.

The request begins with `HJESYN01`, followed by seven little-endian u64 values:
version 1, operation (0 validate, 1 sync), parent fd, pinned job fd, leaf length,
and two zero words. Bytes 64 onward hold one 1–128 byte `[A-Za-z0-9_-]` leaf and
zero padding. Descriptor values must fit a nonnegative Linux int. This is the
original retirement query's leaf domain.

Validation performs `fstat(job)`, `newfstatat(parent, leaf, AT_SYMLINK_NOFOLLOW)`,
then the original short-circuit identity checks. The directory entry must be a
directory owned by the effective user, with mode exactly 0700 and the pinned
device/inode. Sync performs that validation, a real parent `fsync`, and repeats
validation. No success is returned before the second identity check.

Each of the eight output words is: operation (zero at terminal), result, positive
errno, issued syscall count, successful parent sync count, completed identity
validation count, phase (9 at terminal), and zero. Results are 0 success, 1 private
continuation, 2 invalid frame, 3 kernel error, 4 replaced/unsafe entry, 5 wrong
buffer extents, 6 invalid state, 7 invalid syscall result, or 8 changed source.
An already successful `fsync` is recorded before source-custody rejection, so a
changed request cannot erase evidence of that completed effect.

The exact current Python behavior is preserved for interrupted calls: `fstat`
and `fsync` retry EINTR; `newfstatat` reports EINTR. The HIA state machine performs
those retries within the same observation deadline. Python signal callbacks
that raise exceptions are outside this private native component's qualification.

## Build and retained evidence

Run `build_job_entry.py` with isolated, non-optimized Python (`-I -B`), the selected
Core source, retained compiler tools, compiler image, exact producer report/hash,
the current Runtime helper, and a fresh output directory. The builder readmits
either the original controller-tools B2 or a retained cold B3 with its complete
nested qualification and all three physically rechecked generations. The latter
is explicitly development reuse; it does not recreate the original process or
inode custody. Compilation keeps the original 10 CPU seconds, 20 wall seconds,
and 1 MiB compiler output/workspace limits. No compiler success is inferred from
the presence of an output file.

`qualify_job_entry.py --build BUILD --output NEW_DIRECTORY` executes the native
owner in the qualifier's own traced children. It checks real directory effects,
original Python outcomes and effect order, actual original Python kernel EINTR
behavior, exact errno, invalid frame/extents, and source changes before and after
sync. Kernel stop type comes from `PTRACE_GET_SYSCALL_INFO`, not a guessed toggle.
Original Python `fstat` is classified by the observed syscall arguments, including
libc's possible empty-path `newfstatat` form. Each native observation keeps one
fixed 20-second deadline.

The retained R2 run passed 60 cases: 22 original-function comparisons, three
complete-original-owner kernel interruption comparisons, 15 frame refusals, six
capacity refusals, 12 explicitly injected syscall errors, and two source-custody
controls. Native execution completed 13 real parent syncs. Five controls changed
the entry after a successful sync and were refused. Every fixture restored the
original inode, 0700 mode, and witness content. Raw observations and terminal
receipts are retained alongside the source.

## Integration boundary

This component has no public tool registration and changes neither the 39 native
frontends nor the 138 public contracts. It does not open or close the caller's
descriptors, acquire a lock, publish a fence, replace the complete retirement
owner, qualify Darwin/ARM, or authorize removal of the existing stack. Its native
syscall success is component evidence; production and whole-runtime qualification
remain false. The caller must still satisfy the original directory pinning,
locking, fence publication, and process lifetime contracts.
