# Native retirement directory namespace

This development component moves the name policy of
`_retirement_require_only_fence_namespace` into HIA. HIA admits the private frame,
owns the directory stream state machine, parses Linux directory records, decides
whether each name is allowed, and closes its acquired stream. The fixed assembly
boundary only marshals `openat`, `getdents64`, and `close` and returns raw kernel
results. No entry is opened, read, followed, or modified.

`reference_functions.py` retains the selected original Python function.
`author_namespace.py` requires that function's canonical AST to match a supplied
Runtime helper. The qualified helper has SHA256
`d6f4d550a40675c786fbb5551a60aaa26059e178510dcf5c5b1322b84d06335a`.
The full helper and the author imports remain bound in the build receipts.

## Private ABI

The caller lends three disjoint valid buffers: 64 request bytes, 64 output bytes,
and 4352 workspace bytes. It owns and keeps a readable job directory descriptor
open for the complete call. It keeps the request unchanged. The assembly entry
initializes output and workspace only after HIA's exact extent requirements are
satisfied. Other extents return 5 without changing either buffer or issuing a
syscall. This ABI is qualified only for little-endian Linux x86-64.

The request contains the eight bytes `HDIRNS01`, little-endian u64 version 1,
the nonnegative directory descriptor fitting a Linux int, and 40 zero bytes.
The owner opens `.` relative to that descriptor using
`O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW`. This creates an independent
directory stream that starts at the beginning and preserves the caller's offset.
It reads up to 4096 bytes per `getdents64` call.

HIA checks every record's minimum size, eight-byte alignment, extent within the
returned batch, nonempty name, and terminating NUL. It accepts only the exact
byte names `.`, `..`, `launch.lock`, and `launch.json`. Inode, offset, and type
fields do not affect the original name-only policy. Invalid UTF-8 is compared as
bytes. A foreign name ends the scan immediately. Success requires observed EOF
and confirmed closure of the independent stream.

The eight output u64 words are operation (zero at terminal), result, primary
errno, issued syscall count, parsed record count, nonempty batch count, cleanup
errno, and effect flags. Flags 1, 2, 4, and 8 respectively record acquisition,
close attempt, confirmed close, and EOF. Successful allowance requires flags 15.
Results are 0 allowance, 1 private continuation, 2 malformed frame, 3 syscall
error, 4 foreign name, 5 wrong extents, 6 malformed directory record, 7 uncertain
close, 8 changed source, or 9 invalid state/syscall result. An existing primary
refusal is retained when cleanup also reports an error. Close is never retried.
Observed acquisition and close effects are recorded before a source-change
refusal, and every acquired stream has exactly one close attempt.

## Native build and qualification

Run the author and builder with isolated, non-optimized Python (`-I -B`), an exact
Core source selection, an admitted compiler image and producer report, the
Runtime helper, and a fresh output directory. `build_namespace.py` supports the
original controller-tools B2 and retained cold B3 development custody. Relocated
cold evidence requires the unchanged outer and nested reports, all three actual
generation images, the original compiler HIA source, and a separate explicit
path mapping. The reports are never rewritten. Compilation retains 10 CPU
seconds, 20 wall seconds, a 1 MiB compiler workspace/output, and three seconds
for cleanup. The host's actual syscall and directory-record layout is checked
by `abi_probe.c`; the linked owner has no runtime dependency or relocation.

`qualify_namespace.py --build BUILD --output NEW_DIRECTORY` traces only its own
children and operates only on owned fixtures. Each observation has a fixed
20-second deadline. `PTRACE_GET_SYSCALL_INFO` identifies actual entry/exit stops.
The observer records the exact syscall arguments and outcomes, uses real guard
pages and leading canaries, confirms the owned descriptor disappears after
kernel close, and verifies caller descriptor identity, offset, names, and file
content. Error injections and synthetic directory batches are explicitly
labelled. Injected close errors follow a real successful close and therefore
cannot leak a descriptor or masquerade as confirmed native cleanup.

The retained Core 7f / ROG qualification passed 66 cases: 15 original Python and
kernel comparisons, six malformed frames, six capacity refusals, three source
changes, 11 malformed directory records, six positive record boundaries, seven
foreign byte names, nine syscall error injections, an original getdents EINTR
comparison, an observed cleanup-semantics difference, and a primary-refusal
preservation case. There were 49 actual successful kernel closes. Cases include
empty and allowed directories, allowed names containing directories or symlinks,
non-UTF-8 names, a directory with 4098 entries, invalid descriptors, full 4096-byte
records and batches, and source changes after open, read, and close. Raw cases,
fixture receipts, the original build, and the authoritative durable terminal
receipt are retained in `receipts`.

## Explicit integration limits

The independent stream intentionally preserves the caller's directory offset.
CPython's original `scandir(fd)` can reset a shared offset; original comparisons
use a separately opened reference descriptor. Reopening `.` also has its own
permission and directory-lifetime checks. This qualification does not establish
equivalence for every libc stream effect or concurrent directory mutation.

Native close errors are exposed and prevent allowance. The traced original
Python implementation suppressed an injected closedir error; that difference
is retained explicitly. The original getdents EINTR comparison did agree.
Signal callbacks that raise exceptions are outside this component's scope.

There is no public route registration, independent VM claim, production
qualification, full retirement owner, or authorization to remove the existing
stack. Directory pinning, locking, fence read/publication, and complete process
lifetime custody remain the caller's responsibility. This component changes
neither the public contract inventory nor the existing runtime route selection.
