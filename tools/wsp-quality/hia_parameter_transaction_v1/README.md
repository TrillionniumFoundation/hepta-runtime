# Native HIA F64 head147 parameter transaction

This component performs the parameter byte writes and inverse writes in
HIA-generated machine code. It operates on the actual 147-coordinate F64
head projection derived from the retained E6 parent and Direct candidate
checkpoints. The complete typed artifact is 1656 bytes: a preserved 480-byte
header followed by 147 little-endian binary64 words.

The actual forward call produced all 147 candidate words and the complete
candidate artifact hash. The inverse call restored the complete parent
artifact hash. There are 87 changed words, 60 unchanged target words and
606 changed bytes. These are exact F64 representations; no F32 conversion or
split-F32 representation is used.

## Existing HIA implementation and ABI

The implementation uses the existing
`hepta.hia.program.direct-linux-x86_64-borrowed-bytes.v1` profile from Hepta
commit 321daf28ef230a532f0f382469a9f6fc4f4fa249. Only 21 required source files,
386712 bytes, were retained. Their full hashes are in COMPILER_SOURCE_PINS.json.
The unchanged direct-emitter implementation hash is
929d12c5e99c8df5cc8c138aad7e9d527560b31dd8953126beec0a2920f0febe,
identical to the observed online backend.

The registered Agent MCP emit tool exposes scalar entrypoints and has no
foreign-buffer export argument. This component therefore uses the existing
standalone `emit_program_machine` and `compile_program_machine` APIs in an
isolated build. It does not add an ABI, change a profile, register a new tool,
or update a running service.

The explicit borrowed-byte manifest is
`(("wsp_f64_147_transaction", 1656),)`. The exported C ABI has six input
words and one packed u64 result:

| Position | Meaning |
| --- | --- |
| 1 | Mutable artifact pointer |
| 2 | Artifact byte length, required 1656 |
| 3 | Read-only expected-old payload pointer |
| 4 | Expected-old byte length, required 1176 |
| 5 | Read-only replacement payload pointer |
| 6 | Replacement byte length, required 1176 |
| Result, upper 32 bits | Borrowed-byte ABI status |
| Result, lower 32 bits | Core status |

ABI status 0 enters Core; 1 rejects an excessive extent, 2 a nonempty null
range, 3 a wrapping address range and 4 an overlapping mutable range.
Read-only expected/replacement buffers may alias each other. Live allocations,
correct actual extents, exclusive artifact access and absence of concurrent
mutation remain caller obligations.

Core status 0 means success; 1 means an incorrect exact length; 2 an
expected-old mismatch; and 3 a nonfinite expected or replacement F64 word.
The loader checks the complete ELF hash and kernel-confirmed memfd seals
before loading it. It has no Python write fallback.

## Two passes and the no-partial-write property

The Core has 11 blocks and 58 operations. Its first pass performs only
loads, comparisons and scalar calculations. It checks every expected-old byte
and both input words' finite classification before the second pass can start.
Each word's exponent is read from its two most significant little-endian bytes;
an all-one binary64 exponent rejects both infinities and every NaN payload.
Signed zeros, subnormals and the largest finite numbers remain valid.

The sole buffer.store operation is in the second-pass block. The byte index
starts at zero and increments to 1176. It writes only artifact offsets
480 through 1655. The 480-byte header and both read-only inputs remain
unchanged. Inverse application uses the same kernel with expected/replacement
payloads exchanged.

Under the documented Core semantics and caller assumptions, the validation
loop preserves the original artifact. For every validated prefix, old bytes
match and all encountered F64 word boundaries have passed the finite checks.
Its finite-check offsets are bounded by 1168+7=1175. On complete validation,
the write loop establishes the replacement prefix one byte at a time; every
load and store remains inside the already-checked extents. This source-level
argument explains why validation failures return without any store.

This is not an all-input machine-model proof. The installed independent Safe
Core profile is acyclic and admits at most one borrowed range; this kernel
contains loops and three ranges. Complete ISA refinement, malicious native
pointers, concurrency and interruptions during the write phase are not
proved here. An interruption is distinct from a completed validation failure.

## Actual qualification

The ELF contains 4917 bytes of generated machine text with a 1152-byte
function frame. Its object is 5712 bytes; the shared ELF is 17760 bytes.
Emission used hia-direct and GNU ld 2.44, without C, Rust or LLVM code
generation, an external assembler, or a host write implementation.
The separately run public build script reproduced the exact object and ELF
hashes.

| Actual native cases | Calls |
| --- | ---: |
| Real candidate forward and complete parent inverse | 2 |
| Expected-old mismatch at each of the 147 coordinates | 147 |
| Replacement NaN at each coordinate | 147 |
| Matching current/expected NaN at each coordinate | 147 |
| Signed zero, signed subnormal and largest finite words, forward/inverse | 36 |
| Signed infinity and signalling NaN controls | 12 |
| Incorrect lengths | 10 |
| Null, address-wrap and mutable-alias guards | 8 |
| Permitted read-only alias | 1 |
| Total | 510 |

All 39 success calls produced the exact required bytes. All 471 rejected calls
left the complete supplied artifact unchanged. Every read-only input remained
unchanged. The normal real-candidate forward result was checked word by word
and by full-artifact equality; the inverse restored all 1656 bytes and the
parent hash. Source fixture files remained unchanged.

The qualification took 0.022298 seconds of wall time and 0.022297 seconds of
host CPU time. This measures this small mechanical qualification only.
The complete private observation file retains every status, artifact hash
and all six actual ABI argument words. No new model training, full Actor
evaluation or policy-world sampling occurred.

## Actual quality rejection followed by HIA inverse

A separate integration demonstration called the writer on the real parent
projection, then called the retained HIA quality gate on the previously
observed failed Direct/E6 comparison. The gate returned mask 30.
The host coordinator then invoked this HIA kernel in reverse and recovered
the exact parent artifact hash.

This adds exactly two native parameter calls and one native quality call to
the 510 qualification calls. Its public audit is
rejection_integration/AUDIT.json. The reused statistical observation remains
a diagnostic with external statistical validity false; no new confidence or
deployment assertion was made. The host coordinates these three native
calls. The finite-check/write/inverse work and quality decision are executed
by the respective HIA-generated ELFs.

## Reproduce

Provide the exact pinned compiler tree from the private bundle or the stated
upstream revision. The builder verifies all 21 source files before importing
the package, and requires a fresh process:

```bash
python build.py \
  --compiler-root /absolute/path/compiler_pinned \
  --output-dir /absolute/path/new-build
```

The retained ELF hash is
3507d518815d36aaab6ef3b9665a90a726b9d5ed0d41040dac27bcab1b1081fb.
Use the actual private typed fixtures and their word-identity manifest:

```bash
python qualify_parameter_transaction.py \
  --native /absolute/path/new-build/PARAMETER_TRANSACTION.so \
  --sha256 3507d518815d36aaab6ef3b9665a90a726b9d5ed0d41040dac27bcab1b1081fb \
  --parent /absolute/path/PARENT.safetensors \
  --candidate /absolute/path/MCP_CANDIDATE.safetensors \
  --word-identities /absolute/path/HEAD147_WORDS.private.json \
  --output-dir /absolute/path/new-qualification
```

The private bundle retains the exact compiler files, machine code, typed
fixtures, original 147-coordinate mapping, raw build receipts, complete
observations and the rejection/inverse integration evidence. Public files
contain source, pins and compact results.

## Integration boundary

HIA operates on this already-validated fixed-layout memory projection. It
does not parse gzip JSON or safetensors metadata, reconstruct the whole
checkpoint, or authenticate parent model identity by itself. The host binds
the source checkpoint/projection identities and supplies live buffers.

Persistent publication, locks, fsync, crash recovery and unknown-hash conflict
handling belong to the separately qualified host recovery layer. This memory
component does not replace that layer or assert that an entire file
transaction is pure HIA. No active model, production service, runtime
registration or statistical quality gate was modified.
