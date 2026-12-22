# Native retirement fence file reader

This development component implements the OS-reading portion of
`_retirement_read_fence` and the private file checks of `private_open_job_file`
in HIA. HIA controls admission, syscall ordering, EINTR decisions, metadata
checks, the single completed read, identity comparison, and descriptor custody.
The assembly boundary only marshals six Linux x86-64 syscalls: `openat`, `fstat`,
`geteuid`, `read`, `newfstatat`, and `close`.

The selected original functions are retained in `reference_functions.py`.
The author requires their canonical AST to match the supplied Runtime helper
and the embedded private function in `jobs.rs`. The qualified helper is
SHA256 `d6f4d550a40675c786fbb5551a60aaa26059e178510dcf5c5b1322b84d06335a`.
Full supplied source snapshots and compiler imports remain identified in the
build receipt; unrelated Rust changes do not relax the selected-function guard.

## Private ABI and ownership

The caller lends disjoint valid buffers of exactly 64 request bytes, 64 output
bytes, and 9216 workspace bytes, and keeps the request unchanged. Other extents
return 5 before changing output/workspace or issuing syscalls. The request is
`HFREAD01`, little-endian u64 version 1, a nonnegative job-directory fd fitting
a Linux int, and 40 zero bytes. The borrowed directory remains open and owned
by the caller. This ABI is qualified only on little-endian Linux x86-64.

The component opens only `launch.json` relative to the borrowed descriptor,
with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`. ENOENT returns absence;
other open errors refuse. The private check requires a regular inode, one link,
effective-user ownership, and no group/other write bits. A second `fstat`
requires permission mode exactly 0600 and size at most 8192.

The owner issues the original 8193-byte `read` request. It retries an interrupted
call but never fills a completed short read. It performs the original subsequent
`fstat` and no-follow path `newfstatat` before comparing the read length and all
eight stamp items: device, inode, complete mode, uid, link count, size, mtime_ns,
and ctime_ns. Kernel timestamp seconds and nanoseconds are compared separately
without narrowing their combined range. Their canonical Linux nanoseconds
range is checked; malformed synthetic kernel structs are an explicit refusal.
Unrelated gid and atime fields do not participate in the original stamp.

The eight output u64 words are operation (zero at terminal), result, primary
errno, issued syscall count, transferred fd, observed raw length, cleanup errno,
and flags. The flags are 1 acquisition, 2 completed read, 4 admitted post-read
fstat, 8 admitted path stat, 16 transfer to the caller, 32 close observed, and
64 successful close observed. Ready-for-record-validation requires flags 31.
The raw bytes occupy workspace offset 832 for the reported length.

Results are 0 raw bytes and fd ready for record validation, 1 private continuation,
2 malformed request, 3 syscall error, 4 unsafe private file, 5 wrong extents,
6 retirement mode/size refusal, 7 changed file, 8 changed source, 9 invalid
state/syscall result/stat ABI, and 10 absence. The transferred-fd word is all
ones except at result 0. Error-path raw bytes are observations, not an accepted
record. The component never fsyncs, writes, creates, renames, or deletes a file.

On result 0, the fd remains open at the observed read offset. The caller must
retain it through subsequent record validation and then close it. Every failure
after acquisition attempts to close only that acquired fd, exactly once. Open,
fstat, and read retry EINTR as observed in the original Python implementation.
Path stat and close do not retry. An owning process/deadline is still required
to bound repeated interruptions and reclaim resources on termination.

## Build and observed qualification

Run `build_fence_reader.py` with `-I -B`, exact Core source and compiler tools,
an admitted compiler image/producer report, `--reference` for the Runtime helper,
`--private-reference` for `jobs.rs`, and a fresh output directory. Retained cold
B3 reuse requires the unchanged complete reports, all three physical generation
images, the original compiler HIA source, and a separate explicit relocation
map. The original reports are not rewritten. The compile budget remains 10 CPU
seconds, 20 wall seconds, and 1 MiB workspace/output, with three seconds for
cleanup. `abi_probe.c` checks actual host layouts; the linked owner has no runtime
dependency or relocation.

`qualify_fence_reader.py --build BUILD --output NEW_DIRECTORY` uses real owned
files and traced owned children. A distinct stop after the component returns
allows the observer to verify a successful fd is still live, has its original
flags, and has the expected offset. Caller cleanup is then traced separately.
Each observation has one fixed 20-second deadline, actual syscall-stop identity,
leading canaries, and real trailing guard pages. Explicit errno substitutions,
stat-field substitutions, and reduced kernel read capacities are labelled in
the raw observations; they are not presented as naturally occurring faults.

The retained ROG / Core 7f run passed 106 cases: 18 complete original-reader
comparisons, 37 original OS-prefix comparisons, 26 original stat-field
comparisons, six malformed frames, six bad extents, eight source changes,
three cleanup-semantics differences, and two malformed kernel timestamp cases.
It observed 12 successful fd transfers and subsequent caller closes, and 75
real error-path closes. It covers regular/missing/linked/symlink/directory/FIFO
files, permission and 8192/8193-byte boundaries, original EINTR behavior, actual
short kernel reads without completion loops, path replacement, overwrite,
growth, truncation, mode/time changes, all eight stamp items, and ignored fields.

The OS-prefix oracle is an explicit AST projection that retains the unchanged
original statements up to `_retirement_json(raw)` and the original exception
handler, then returns raw bytes and fd. The 18 complete-reader cases execute
the full original Python function. This distinction is recorded per case.

## Explicit differences and remaining integration

The original private helper performs its first fstat before the outer reader's
cleanup handler. Two injected first-fstat errors left its fd live at function
return; the traced owning child subsequently exited. The HIA component closes
that owned fd before returning failure. The receipts distinguish function-level
cleanup from process-exit reclamation and do not claim that leak behavior is
preserved. When cleanup itself reports an error, HIA preserves the primary
refusal and exposes a separate cleanup errno. The original Python handler can
replace the primary error with its close exception; three controls retain this
difference explicitly. Injected close errors follow a real kernel close, and
there is no retry that could close a reused descriptor.

Ready raw bytes do not mean an accepted retirement fence. JSON decoding,
canonical encoding, schema/qualification tuples, query binding, directory/lock
identities, publication, locking, and complete process ownership remain outside
this component. Arbitrary byte-prefix cases intentionally do not validate JSON.
The caller must compose those checks and preserve all original lifetime/race
contracts. There is no public registration, independent VM qualification,
production or full-owner qualification, or authorization to remove the old stack.
