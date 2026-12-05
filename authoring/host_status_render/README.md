# Linux hardware JSON in HIA

This component renders the complete Linux `HARDWARE_CODE` JSON schema from the
collector's immutable `HHSF0001` facts. The resulting executable contains two
admitted native HIA images: the schema renderer and the integer binary64 number
converter. Its mechanical transport only reads stdin, calls those images, writes
the completed JSON, and exits. Runtime Python, Rust, libc and subprocesses are
not used.

The renderer is an independent module: 63 functions, 1,131 blocks and 4,252
operations. The original 128-function, 1,536-block and 8,192-operation limits,
per-function block limit and block-parameter limit remain unchanged. Source
authoring preserves the imported scalar helpers and proves their inverse before
the original HIA verifier runs. `REPRODUCTION.json` is the unmodified original
author receipt; `native/host_hardware_linux_render.hepta` is the complete source
whose bytes the original native compiler consumed.

## Current qualification

The current native executable passed **265 of 265 controls**: all ten original
acquisition fixtures, fourteen malformed-facts refusals, 235 original CPython C
API clock vectors and six signed-clock domain refusals. Each invocation
captured the complete ELF through `/proc/<own-child>/exe` at its first exec trap
and compared it with the original producer's whole ELF identity. The whole HIA
source, producer/admission receipts, number qualification and retained
facts/reference input inventory were read again at the end. The original
20-second per-invocation limit was retained. The 241 clock runs totaled
0.422849236 seconds, with a maximum of 0.004544421 seconds. The separate 24
schema/refusal runs totaled 0.3629099999 seconds, with a maximum of 0.274483579
seconds.

For each positive case, the bytes of the JSON output match the complete original
Python helper's output after replacing only the independently sampled timestamp
with the original C API conversion of the signed clock already present in the
native facts. Both original outputs remain unchanged on disk. The separate
clock controls compare the complete JSON bytes for each fixed time, including
negative times and binary64 rounding boundaries. Two independent real-time
samples are not required to return the same timestamp.

The ten fixtures cover empty hardware, scalar values, hardware-monitor ordering
and read failures, GPU glob/vendor gates, power and firmware attributes,
accelerators and Thunderbolt, all fields together, multiple read chunks,
multiple directory chunks, and symlinks/broken links. The refusal cases cover
incomplete frames, magic/length/count errors, invalid clocks, reserved words,
record extent/order/status errors and mismatched group-end paths.

This milestone qualifies **rendering retained actual native facts**. It does not
qualify a new live collector/renderer composition, configured-host routing,
public MCP admission, macOS behavior, installed execution or the whole runtime.
The source-registration/catalog gates do not replace those remaining checks.

## Schema and numeric semantics

`render.pseudo` owns framing, ordering, duplicate-key behavior, schema emission,
hardware-monitor indexing and numeric scheduling. `text.pseudo` implements
UTF-8 maximal-subpart replacement, universal newlines, Unicode stripping,
`splitlines`, JSON ASCII escaping, basename handling and stable indexing. Paths
are strict UTF-8: unpaired filesystem surrogates would also be rejected by the
original strict JSON consumer.

The number image is the original admitted `host_binary64_number.hepta` image,
with its complete 1,426-case actual native qualification and producer chain.
Requests contain the original raw bytes and the applicable scale. Sequence
numbers and exact response extents bind each reply to its pending field. Invalid
numeric text produces `null` with the original availability semantics. A
nonfinite number refuses the entire output, matching the original helper's
inability to pass a strict JSON consumer; it is not silently converted to null.

The module retains the collector's current physical limits: at most 64 MiB of
facts and 8 MiB per acquired file, 65,536 indexed monitor entries, and at most
8 MiB of completed JSON. Its workspace is 2 MiB; the transport reserves disjoint
facts, number-request and JSON buffers. These limits do not establish equivalence
for every possible original filesystem input. In particular, very large
ignored CPU/memory text, unusual filename domains and complete platform routing
remain separate closure work.

## Original clock semantics

The original helper emits `int(time.time() * 1000)`. CPython 3.14.4 converts
non-integral seconds by first rounding its signed 64-bit nanosecond value to
binary64, then dividing by one billion. Multiplication by one thousand rounds
again before integer truncation. For example, the actual C API maps
1,001,000,000 nanoseconds to 1,000 milliseconds; integer flooring would return
1,001. The original C implementations are
[PyTime_AsSecondsDouble](https://github.com/python/cpython/blob/v3.14.4/Python/pytime.c)
and [time_time](https://github.com/python/cpython/blob/v3.14.4/Modules/timemodule.c).
Their complete Git blob and SHA256 identities are retained in the timestamp
milestone receipt.

`time.pseudo` implements these three round-to-nearest-even steps with bounded
integer arithmetic. It preserves CPython's integral-seconds fast path, handles
negative times without unsigned wraparound, and refuses times outside the
original signed PyTime domain. The native image does not call Python or use
host floating-point instructions to implement this conversion.

The observer calls the actual `PyTime_AsSecondsDouble` C symbol and checks all
235 retained C API vectors before and after native execution. It binds the
running interpreter through its own `/proc/self/exe`, and binds the C symbol's
loaded read/execute mapping to the complete physical interpreter/library image.
Both the official private Desktop runtime and ROG's original Python 3.14.4
runtime produced the same retained vectors. This reference machinery runs only
in the qualification observer.

The previous native renderer was run through the same clock controls and
failed 136 of 241 cases. Its complete failed receipts and old ELF are retained.
An initial clock observer accidentally reused `seconds` for the sample clock,
overwriting the original elapsed-time metadata. That report was retained,
the field was renamed to `sample_seconds`, and both old/new 241-case suites
were executed again. The current report preserves the original elapsed-time
field and per-invocation budget. The original 24-case observer was unaffected.

## Producer and retained failures

The native source was compiled with the actual original D2c source/profile/cold
tuple: source `2c5b3f5dce7a574dfe31ee892c8f4cf87fb205b7`, tree
`8f854cd421a2159e9a73a0b6938bbedeaa67712c`, profile `a0ababc671a60ff3...`, and
original cold receipt `fa0693069450a627...`. The original
`CurrentServiceCompiler` constructor and physical cold-reader checks ran; no new
cold build was started. The original integer number image was embedded unchanged.

The first renderer author run failed at the original HIA type verifier. Internal
status-return helpers were corrected to use u64 while the public entry retained
its u32 ABI. A later upload failed with ENOSPC and its guarded launch remained
unknown. That old job, absent bundle and missing unit/output observations remain
recorded; no result from this milestone relabels that old launch as success.

The successful v3 producer also replaces path-only input reads with stable
descriptor/name checks and rejects symlinks, parent symlinks, hardlinks and
nonregular files. Three original false acceptances and five new boundary
controls are retained. Those five controls qualify the Python producer's input
boundary, not execution of HIA.

A separate Desktop author-only run first failed an added exact POSIX permission
precondition: its borrowed Makefile was `0600`, while the Git mode was `100644`.
Its source bytes and Git executable property matched. A private snapshot was
then created with the fixed Git modes and all 5,152 source files were checked
before and after the successful original author invocation. This author-only
run produced no native image and did not execute a complete Desktop cold reader.
The published HIA source was copied from that private author output and its whole
bytes equal the later actual ROG native producer's source identity.

The historical renderer milestone remains in
`tests/data/hia_host_status_linux/renderer-milestone-20261204.json`. Current
source/image identities, actual jobs, retained failures and scope flags are in
`tests/data/hia_host_status_linux/timestamp-milestone-20261204.json`.

## Reproduction

Use the original physical D2c profile, complete cold graph and source inputs;
the limited Desktop B3/receipt snapshot is insufficient for this constructor.
Output directories must be new. Authoring alone does not qualify execution.

```sh
python3.14 -I -S -B authoring/host_status_render/build.py \
  --profile-root "$D2C_PROFILE_ROOT" \
  --hepta "$D2C_SOURCE_ROOT" \
  --cold-receipt "$ORIGINAL_COMPLETE_D2C_COLD" \
  --number-build "$ORIGINAL_NUMBER_BUILD" \
  --number-build-sha256 904715282076933ce13622ac879c2b984f0f8a2842dddb2e3a372b045c30f1f0 \
  --number-qualification "$ORIGINAL_NUMBER_QUALIFICATION" \
  --number-qualification-sha256 20a8bbaa054c67554ef2f75d9ca84c1a2dc538190aedda25f122e0b3035c76fa \
  --output "$NEW_RENDERER_BUILD"

python3.14 -I -S -B tests/hia_native/host_hardware_linux_render.py \
  --native-observer tests/hia_native/host_hardware_linux.py \
  --original-fixture-receipt "$ORIGINAL_COLLECTOR_FIXTURES" \
  --timestamp-reference tests/data/hia_host_status_linux/timestamp-cpython-3.14.4.json \
  --build-receipt "$NEW_RENDERER_BUILD/build.json" \
  --build-sha256 "$ACTUAL_RENDERER_BUILD_SHA256" \
  --source-root "$RUNTIME_SOURCE_ROOT" \
  --elf-sha256 "$ACTUAL_RENDERER_ELF_SHA256" \
  --output "$NEW_RENDERER_CONTROLS"

python3.14 -I -S -B tests/hia_native/host_hardware_linux_timestamp.py \
  --native-observer tests/hia_native/host_hardware_linux.py \
  --original-fixture-receipt "$ORIGINAL_COLLECTOR_FIXTURES" \
  --timestamp-reference tests/data/hia_host_status_linux/timestamp-cpython-3.14.4.json \
  --build-receipt "$NEW_RENDERER_BUILD/build.json" \
  --build-sha256 "$ACTUAL_RENDERER_BUILD_SHA256" \
  --source-root "$RUNTIME_SOURCE_ROOT" \
  --elf-sha256 "$ACTUAL_RENDERER_ELF_SHA256" \
  --output "$NEW_TIMESTAMP_CONTROLS"
```

Use the actual hashes from a new producer when reproducing. The historical
milestone's ELF/build hashes are evidence, not values to assign to future output.
