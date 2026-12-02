# Controlled compiler worker protocol

This source adds an optional one-shot Linux mode to the isolated Rust compiler.
The original three-path research CLI is unchanged. The mode does not create a
Runtime authorization or a durable attempt. Its controller must own both before
launch. No controller MCP route is implemented by this crate alone.

Invoke only `hepta-shared-cosine-compiler --source-stdio-v1`. Standard input must
be a read-only regular memfd with WRITE, GROW, SHRINK and SEAL seals already set.
A pipe, writable descriptor, ordinary file or unsealed descriptor is refused.
The entire input is bounded and read before the existing runtime post-read
seccomp filter is installed. Only then are original sources decoded and the
unchanged numerical compiler called.

The request is byte-exact:

| Offset | Encoding | Meaning |
| --- | --- | --- |
| 0 | 8 ASCII bytes | WSPCMP01 |
| 8 | u64 little endian | Parent byte count, exactly 3286207 |
| 16 | u64 little endian | Basis byte count, 1 through 4194304 |
| 24 | 64 lowercase hex ASCII bytes | Controller attempt ID, echoed without authority |
| 88 | Parent bytes then basis bytes | Complete original files, no trailing bytes |

The same three complete parent/basis pins and original array contracts are
checked before any model work. There is no candidate, selection, caller path,
executable, radius, label override or held member in this input.

A successful response is WSPRES01, followed by a little-endian u64 JSON length,
a u64 candidate length, compact JSON, then exactly 98304 selected F32 bytes.
JSON is at most 65536 bytes, so the complete frame is at most 163864 bytes.
The response binds the attempt echo, complete input frame, original source,
actual selected bytes, compiler evidence and actual operation counts.
EOF and successful exit are mandatory. Partial output or process exit alone
is not a valid result. The controller must independently parse, hash and
validate the stored F32 bytes, exact radius, source and graph before publication.
Compiler execution observation is separate from independent dev/held validation.

The child enforces at most 1 GiB virtual memory, 70 CPU seconds, 32 file
descriptors, no core file and zero regular-file growth, never raising an
inherited limit. Controller death kills the child. The existing cooperative
60-second compiler and 30-second differential limits remain in force; the
controller must add a hard wall deadline and kill/reap on expiry or cancellation.

After input capture, the reused Linux filter denies new file opens, network
operations, process creation/exec and several cross-process access routes.
It is a denylist, not a complete filesystem/user/network namespace sandbox.
The sealed input and absence of writable model descriptors are separate
requirements. Dynamic system libraries are outside the executable/source hash
claims. The standalone CLI probe verifies actual file-open, socket and process
creation refusals; it performs no original model fit.

The worker has no network acquisition, model write, checkpoint publication,
automatic retry, held evaluation, optimizer updates or adoption route.
A server-owned durable semantic identity must exclude packaging/session nonce
changes and charge the complete fixed upper budget before spawning. An unknown
attempt must never obtain a new budget by restarting this binary.

Only this isolated crate adds direct anyhow/libc dependencies for the reused
filter and descriptor controls; the runtime root manifest and lock are untouched.
The libc resolution is the already committed isolated 0.2.191 entry. The anyhow
1.0.104 leaf/checksum is copied from the runtime's existing resolved lock and
the resulting isolated lock is verified with --locked in CI.

Public probes deliberately fail the three-original-source gate. Their success
is not real checkpoint compilation, full model evaluation or production
qualification. Existing source-bound research results retain their old hashes.
