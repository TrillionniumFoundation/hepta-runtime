# HIA Linux `host_processes` helper

This component replaces the Linux process-list execution in
`src/mcp/runtime/process_ops.py` with a HIA-owned implementation. It is an
independently qualified component: the public route and operator authorization
remain separate integration work. Darwin and process signalling are outside this
component. The original helper remains available as the differential oracle
until the complete public service replacement is qualified.

## Ownership and execution boundary

`list.pseudo` and `author.py` generate
`native/host_processes_linux.hepta`, a schema v9 HIA program. HIA owns directory
record parsing, PID sorting, pagination, UID extraction, process identity
comparison, UTF-8 validation, universal-newline conversion, Unicode trimming and
truncation, JSON escaping, output bounds, and all success/error decisions.

`linux_adapter.S` is a mechanical Linux x86-64 syscall transport. It reads one
fixed-size request, calls the actual native HIA image, dispatches the six effects
listed below, acknowledges their raw results, and writes the final returned
bytes. The linked ELF is static, has no dynamic loader or libc, and does not
execute Python or Rust. Python is used only to author/build the image and to run
the independent original-oracle qualification.

The HIA source has 49 functions, 367 blocks and 2,602 operations. The qualified
source SHA-256 is
`8d9d1f0497b62a7cfe4140153f3bf168394051d251156e15e1e3a26c0c9db5b7`.
The executable SHA-256 is
`a3f50913bab8034a939359a7646abaa0eddb66d33ea3c1754322608a423715b4`.
The exact native image, source, compiler, transport and executable identities
are recorded in `qualification/`; `qualification/v5/` contains the latest run.

## Private request and effect ABI

The executable accepts exactly 32 bytes followed by EOF. All words are unsigned
64-bit little endian:

| Offset | Value |
| --- | --- |
| 0 | Eight ASCII bytes `HPNQ0001` |
| 8 | `after_pid`, at most `4294967295` |
| 16 | `limit`, clamped to `1..128` |
| 24 | Zero |

The public controller must independently apply the original typed JSON request
rules, including `Option<u32>` / `Option<u16>`, defaults, configured operator
host selection, and `allow_execute`. The private binary request is not a public
JSON parser or a permission boundary.

The native image begins with the borrowed-buffer function entry:

```c
uint64_t entry(const void *input, uint64_t input_length,
               void *output, uint64_t output_capacity,
               void *workspace, uint64_t workspace_capacity);
```

Each invocation uses a fresh zeroed workspace. The helper requires at least
1 MiB output and 17 MiB workspace; the standalone transport supplies 1 MiB and
18 MiB. Return values are an output length, `0xffffffdf` for an effect,
`0xffffffff` for an invalid request/result, or `0xfffffffe` for insufficient
capacity. The executable exits 65 without stdout on either refusal status.

An effect consists of six output words:
`HPNE0001, operation, a, b, c, sequence`. A NUL-terminated pathname, when needed,
starts at offset 128 and fits in 128 bytes. The ACK is exactly eight words
`HPNA0001, operation, sequence, raw_kernel_result, 0, 0, 0, 0`, followed by the
exact successful payload. Negative errno values use their 64-bit two's-complement
encoding. The operation and sequence must match the pending effect.

| Operation | Syscall | Arguments / successful ACK payload |
| --- | --- | --- |
| 1 | `openat` | `a=dirfd`, path at 128, `b=flags`, `c=mode`; returned fd, no payload |
| 2 | `read` | `a=fd`, `b=count`; exactly the returned byte count |
| 3 | `close` | `a=fd`; no payload |
| 4 | `getdents64` | `a=fd`, `b=32768`; exactly the returned byte count |
| 5 | `fstat` | `a=fd`; 144-byte Linux x86-64 stat on success |
| 6 | `clock_gettime` | `CLOCK_REALTIME`; two 64-bit words, seconds and nanoseconds |

HIA retries `EINTR` except for `close`. A read file whose close fails is discarded,
matching `Path.read_text()` with its context-manager close. A boot-id read/close
failure produces an empty list. A per-process stat/comm read or close failure
skips that process. Closing a PID/proc directory is best effort; standalone
process exit releases remaining descriptors.

## Preserved Linux semantics and bounds

PIDs are collected from `/proc`, sorted numerically, and filtered strictly above
`after_pid`. The helper keeps up to `limit` stable records and checks one more
valid record to compute `has_more`. An empty page retains `after_pid` as
`next_after_pid`. Each record contains `pid`, `uid`, `name`, and
`linux:<boot_id>:<start_ticks>` identity. The stat start-time token must match
before and after the other process fields are read.

Names follow the original UTF-8 text behavior: normalize CR/CRLF, strip Python
Unicode whitespace, and retain the first 256 Unicode code points. Invalid UTF-8
skips the record. JSON uses the original key order, ASCII escaping, separators,
and trailing newline. The result explicitly reports `snapshot_atomic: false`.

The declared physical input domain is Linux `/proc` on x86-64: numeric PIDs and
start-time ticks, the boot UUID, and stat/comm files shorter than 4,096 bytes.
The boot-id buffer is 128 bytes. The PID array accommodates 4,194,304 entries.
Full input buffers are treated as overlong, not silently truncated. Hostile
synthetic strings exceeding the 1 MiB JSON capacity return `SHORT`; both record
and footer writes are preflighted. Timestamp arithmetic rejects invalid
nanoseconds and unsigned 64-bit millisecond overflow.

## Build and qualification

Use an already qualified current compiler tuple. `build.py` calls
`CurrentServiceCompiler` and preserves its original cold/source admission;
it does not relax the retained `NativeBuild` gate or create a replacement seed.
The build captures source, transport and compiler-adapter bytes, compares the
compiler's source manifest and copied source against those bytes, and rechecks
the captured inputs before publishing the receipt.
Directly pinned Python modules are executed from those captured bytes instead
of an import cache. The original Python oracle is likewise loaded from its
verified source, preventing a timestamp-valid stale bytecode cache from
silently replacing the bytes named by the evidence.

Example, with paths set to the intended qualified installations and fresh
output directories:

```sh
python3 -I -S -B authoring/host_processes_native/author.py \
  --runtime "$RUNTIME_SOURCE" --hepta "$HEPTA_SOURCE" \
  --output "$AUTHOR_OUTPUT"

python3 -I -S -B authoring/host_processes_native/build.py \
  --runtime "$COMPILER_RUNTIME_SOURCE" \
  --compiler-adapter "$COMPILER_ADAPTER" \
  --compiler-adapter-sha256 "$COMPILER_ADAPTER_SHA256" \
  --hepta "$HEPTA_SOURCE" --cold-receipt "$COLD_RECEIPT" \
  --source native/host_processes_linux.hepta --output "$BUILD_OUTPUT"

python3 -I -S -B tests/hia_native/host_processes_native.py \
  --build "$BUILD_OUTPUT" \
  --original "$ORIGINAL_RUNTIME/src/mcp/runtime/process_ops.py" \
  --output "$QUALIFICATION_OUTPUT"
```

Before building regenerated source, publish both generated native files from
`AUTHOR_OUTPUT` into the checkout's `native/` directory. The test refuses source
or original-oracle identities that differ from the composition metadata.

The committed qualification was run on ROG with D6056
(`6056b159a3a9201017976f9f2d6b37910c72ac51`) and its existing admitted B3. Durable
job `1a241c44d1f-e37d-a5eb` completed authoring, compilation and qualification
with exit 0. After enforcing captured-byte module execution, the v5 authoring
and durable build/qualification job `1a241cd2499-e37d-a6eb` passed the same full
controls and reproduced the identical HIA source, native image and ELF. The
actual generated source and receipts were read back with a
pinned file version and verified SHA-256; no unavailable local compiler checkout
was recreated under another owner's identity.

The native evidence covers:

- 29 frozen-input cases with byte-equal output from the independently loaded
  original helper, including limit/page boundaries, Unicode, invalid UTF-8,
  PID reuse, missing/inaccessible files, short reads, interrupts, and close
  failures. The original close-error oracle actually raises from file close.
- Four real `/proc` requests, comparing stable records sampled by the original
  before and after the native invocation. The qualified run compared 16, 1,
  128 and 0 stable records respectively.
- Eight real `strace` close-fault injections (`EIO` and `EINTR`, at the boot,
  first stat, comm, and second stat close), including absence of close retry.
- Six native clock/capacity cases, including the largest representable timestamp
  and a separate footer-capacity boundary after all record guards pass.
- Seven malformed request/sequence controls; input/output/workspace guards;
  and a syscall trace with exactly one exec, of the native ELF.

`qualification/RESULT.json` reports `PASS_LINUX_HELPER_COMPONENT`, with
`public_registered=false` and `darwin_implemented=false`. It does not certify
public controller dispatch, SSH transport, service cancellation, Darwin, or
permission-policy integration. Raw traces, complete build outputs, and earlier
run logs remain in the isolated ROG task directory identified by the receipts.
An earlier v3 qualification assertion counted a reused numeric fd before the
injected close; that test bug was corrected, and both the failed observation
and the later successful run are retained in `READBACK.json`.
The v5 receipt also retains an initial orchestration-path typo that failed with
`ENOENT` before loading the compiler; the successful retry used the exact pinned
v4 product adapter. The earlier qualification records remain unchanged.
