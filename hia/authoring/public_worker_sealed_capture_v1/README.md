# HIA ownership of sealed Worker captures

This development component moves the control flow of the two current
`_hr_seal` calls in `src/mcp/runtime/hia_worker_entry.py` into HIA. It creates
the actual memfd, applies the original mode, completes partial writes, adds
and checks all four original seals, compares one complete readback against
the original byte snapshot, resets the cursor, and transfers the live fd to
the caller. All failure paths after acquisition close that fd exactly once.

The selected original function is retained in `reference_functions.py` and
admitted by an exact AST selection from the supplied complete current helper.
The qualified helper contains 41,555 bytes with SHA-256
`b38d9333aec7185ba6f9d75fb69db948873cacdd2530aed891e62ddf1f83f8c1`.
Its selected function is 947 bytes with SHA-256
`346753c0f4e8657e1affde35f742ff864a9a8ad1162e5685b963e47c50c85809`.
An unrelated future helper change does not silently requalify this receipt.

## Scope and execution boundary

`worker_seal.pseudo` authors the actual HIA module. The compiled HIA owns
request admission, the complete private byte snapshot, write progress,
syscall selection, EINTR decisions, exact seal equality, full byte comparison,
final cursor validation, error precedence and fd transfer. The small assembly
boundary implements only the fixed Linux x86-64 calling convention and
`memfd_create`, `fchmod`, `write`, `fcntl`, `pread64`, `lseek` and `close`.
No Python callback or semantic fallback runs inside the native owner. The
linked object has no runtime library dependency or relocation.

The HIA module has 8 functions, 123 blocks and 650 operations. Its 37,544-byte
source has SHA-256
`0441576cf48b85a72df3950a63727cc1dcc5865319f7bc28760d0d3d57e1e55f`;
the 48,368-byte policy has SHA-256
`cdcdb96ef93a374fa5c2a3ca895176dfc085625a9dbc45ec9fa972f5da6083d5`.
The linked 58,208-byte owner has SHA-256
`bf5f86cd767782a26468e5695210a3e5c88777826f3ab86640509139d22ad6ee`.

The qualified roles are the two existing callers: executable image, at most
1 MiB with name `hepta-selected-worker-entry` and mode 0500; original stdin,
at most 512 KiB with name `hepta-selected-worker-stdin` and mode 0400. Empty
captures preserve the original helper's behavior; higher-level callers retain
their own nonempty checks. This profile does not admit arbitrary new names,
modes or unbounded Python byte strings.

## Native ABI

The owner receives the six ordinary buffer arguments
`(source, source_size, output, output_size, workspace, workspace_size)` and
returns a u32 status. Source begins with eight little-endian u64 words:
`HWSEAL01`, version 1, role 1 or 2, exact payload length, and four zero words.
The payload follows at byte 64. Output is exactly 64 bytes; workspace is
exactly 2,098,176 bytes and is exclusive to this call. The workspace holds an
independent original-byte snapshot and room for the original length-plus-one
readback. These component buffers do not change the compiler's limits.

The output words are operation (zero at completion), status, errno, actual
boundary-call count, returned fd or UINT64_MAX, completed written bytes,
cleanup errno, and observation flags. Success transfers a live fd with
seals exactly 15, original bytes and mode, FD_CLOEXEC, and cursor zero. The
caller owns its later close. A failure never returns a live fd.

| Status | Meaning |
| --- | --- |
| 0 | Exact sealed fd transferred |
| 1 | Internal syscall continuation; not a public completion |
| 2 | Malformed role, header, length or reserved fields |
| 3 | OS error, including a close error that masks an earlier error |
| 4 | Write returned zero before completion |
| 5 | Source, output or workspace extent refused |
| 6 | Seal equality, readback length or full bytes differ |
| 7 | Final seek did not return zero |
| 8 | Borrowed header or payload changed during the call |
| 9 | An impossible kernel ABI result was observed |

Flags 1, 2, 4, 8, 16, 32, 64 and 128 represent acquisition, mode application,
complete writing, seals added, seals checked, full readback matched, cursor
reset and successful transfer. Flags 256 and 512 record a cleanup close
observation and a zero close result. The original close-exception precedence
is preserved; cleanup errno also remains separately visible. There is no
close retry that could accidentally close a newly reused descriptor.

The native source guard is an explicit ABI obligation for borrowed memory.
The original Python function receives immutable bytes. New frame, extent and
concurrent-borrow rejection cases are classified separately from original
function comparisons and are not advertised as original Python input cases.

## Qualification

The final receipt contains 100 passing cases on Linux x86-64, including 68
direct comparisons with the complete original current Python helper running
on CPython 3.14.10. Every comparison observes the actual original and native
syscall sequences in separate owned children. Raw kernel results, explicit
fault substitutions, descriptor names, flags, counts, byte hashes and closes
are retained in `receipts/cases.jsonl`.

The controls cover both roles, every byte value, empty captures, 1 MiB image
and 512 KiB stdin boundaries, real partial and zero-length kernel writes,
single completed short readbacks, missing and extra seal bits, first and last
readback-byte corruption including the 1 MiB final byte, final-seek mismatch,
errors and EINTR at all original boundaries, and close errors masking earlier
write or OS failures. Borrow guards cover header and payload changes after
each of the seven acquisition/validation operations. Malformed extents are
guarded by inaccessible pages and leading canaries.

The final native observations include 27 returned fds actually observed live,
52 real error-path closes, and 106 actual kernel refusals of writes, growth,
shrinkage or another seal on the returned inode. Each transferred fd was then
closed by its caller. Fault injection is explicitly marked and never passed
off as a naturally occurring host failure. Invalid ABI results are a separate
synthetic control domain.

EINTR behavior matches the selected original implementation: `fchmod`,
`write`, `fcntl` and `pread` retry; `memfd_create`, `lseek` and `close` do not.
The corresponding primary implementations can be inspected in CPython
[posixmodule.c](https://github.com/python/cpython/blob/v3.14.10/Modules/posixmodule.c),
[fcntlmodule.c](https://github.com/python/cpython/blob/v3.14.10/Modules/fcntlmodule.c)
and [fileutils.c](https://github.com/python/cpython/blob/v3.14.10/Python/fileutils.c).
Python audit hooks and asynchronous Python exception handling are outside
this standalone native component's API; an owning process still controls
its external lifetime and cancellation.

The current Core 7f cold compiler and its retained source manifest admit the
build. Its original 10 CPU-second, 20 wall-second and 1 MiB compiler workspace
and output limits remain unchanged. Each owned kernel observation keeps the
original 20-second bound. Original producer reports and path identities are
retained; the explicit physical relocation mapping does not claim recovery
of old process or inode custody. Fresh author replay and independently built
local/ROG policy and owner bytes are equal.

The initial 95-case run is retained in the working evidence. Five additional
cases close the specific extra-seal and final-byte comparison risks. During
the final run, an outer evidence driver used an old `build-r1` receipt path
after the new build had succeeded and before any qualification began. That
failed supervisor receipt is preserved. A separate owned continuation first
rechecked every completed build input and then ran all 100 final cases; its
terminal receipt is the successful qualification owner. No failed or unknown
process is included in the passing count.

## Remaining composition boundary

No public MCP route selects this component yet. It does not validate the
Worker subject, catalog, installed inventory, original request JSON, ordinary
entry anchor or complete launch lifetime. It does not change the current
AppArmor profile or solve the separately observed Ubuntu 24 sealed-memfd
execution refusal. It preserves the immutable object contract that the
eventual complete Worker owner must consume. Full Worker, production,
independent-VM and old-stack-removal qualifications remain false.
