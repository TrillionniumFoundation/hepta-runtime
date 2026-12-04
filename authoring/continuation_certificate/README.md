# Native continuation certificate owner

This directory owns the complete HIA implementation of weight_continuation_certificate,
catalog ordinal 123. It preserves the original parameter types, validation order,
SHA commitments, exact arithmetic, worker permits, cooperative deadlines and SDK
result policies. The complete unchanged Rust provider serves as the qualification
oracle. No Rust or Python executes inside the native component.

Component qualification covers the actual handler continuation and physical worker.
The final shared registry, frontend and stdio integration has its own qualification.
These component receipts do not qualify the default Runtime or its other tools.

## Components

| Slot | Source | Role |
| --- | --- | --- |
| 100 | native/continuation_certificate_public_gateway.hepta | Typed-before-admission continuation and whole SDK envelope |
| 104 | native/continuation_certificate_public_params_callable.hepta | Exact original serde_json::from_value parameter domain |
| 105 | native/continuation_certificate_public_diagnostic_callable.hepta | Complete parameter diagnostics |
| 101 | HIA-produced port ELF and scripts/runtime_mcp_certificate_bridge.S | Owned future borrowing the process-wide two-permit pool |

The 112-byte HCCGAC01 action lives at workspace offset 256. Local targets 0, 1
and 2 are global 104, 105 and 101. Only target 2 can remain pending. Whole
extract_gateway growth and retained delivery semantics are inherited; a
capacity retry copies the same reply and never admits work twice.

The private caller preserves the original complete Bellman lifecycle.
Public slot 104 runs before admission. The certificate core, projection,
exact arithmetic, business checks and permits are HIA. Linux clock, clone,
futex, wait and buffer movement remain mechanical assembly.

Create one hub per process and bind all engines to its singleton cell.
Cancellation retires caller interest while the physical worker retains its
permit. Destruction must wait for real reaping. Never create a pool per request.

## Request, result and ownership ABI

HRLYRQ01 has a 48-byte little-endian u64 header: magic, policy version 2/3,
canonical tool-arguments length, clientCapabilities presence 0/1,
clientCapabilities length, decoded UTF-8 name length. Payload order is
arguments, capabilities, name. The first segment is not a runtime context.
Absent arguments are already canonical {}. The original frontend Value owner
handles duplicate keys, canonical ordering and number formatting. Exact
original source and function references are in the gateway composition.

HRTCRS01 returns raw 64, with envelope kind at +8 (0 CallToolResult, 1 ErrorData),
isError observation +16, original constructor policy +24 (request version−1),
payload offset 64 at +32, complete object length +40 and zero +48/+56.
The frontend retains the original request ID. Legacy policy omits resultType;
modern policy includes complete. The oracle uses the original SDK
strip_result_type_for_legacy_peer and fill_missing_cache_hints methods before
comparing whole objects. Successful certificate text substitutes only actual
native elapsed time and native source identities.

Slot 101 returns HBLCLR01 raw 64, extent 64 plus the payload length at +32.
Pending is 0xffffffdf/extent 0; drop is 0xfffffff7/extent 0. RG_CERT_HUB is the
engine-supplied symbol for a pointer to the shared singleton cell. The component
records exports for hub create/bind/unbind/service/wake_fd/close/destroy and
request start/poll/drop/reset.

The 32768-byte future stores phase +8, singleton +16, engine +24, immutable
request pointer/length +32/+40, private tag/job +48/+56, result pointer/capacity
+64/+72, raw/extent +80/+88. Offsets +432/+456 are reserved for the enclosing
pump sidecar. Active reset/destruction and changed pointer, extent, engine,
singleton or continuation mode are refused. Release the pump node before reset.

## Bounds

The existing history.v1 Value owner admits up to 134217696 canonical payload
bytes. The mechanical containers cover that existing domain using existing
buffer profiles. Compiler budgets remain 128 functions, 1536 blocks, 8192
operations, 256 blocks per function and 16 block parameters.

Business limits remain 8192 rows, 1 MiB checkpoint, 8 MiB canonical typed request,
512 KiB result and a 30-second cooperative deadline. Typed errors precede
worker admission; checkpoint SHA checks precede canonical write-budget checks.
The core author checks that two canonical extents plus fixed row descriptors
and inserted sequence field names fit the 260 MiB projection region.

## Reproduce the native build

Use exact Hepta commit d3e2c90173cf733e42b299d0c4274df4b593a12f, tree
8d8b0fb8d015fb7edab302498bb9ed4c74ab6f49. Actual B1/B2/B3 SHA256 is
bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0.

    python3 authoring/continuation_certificate/build_native.py \
      --runtime /absolute/Runtime \
      --hepta /absolute/exact-Hepta \
      --build /absolute/compiler-build \
      --output /absolute/new-certificate-build

Build and output must be outside frozen Runtime source. The driver reconstructs
every authored HIA source, verifies whole byte identity, compiles the twelve
members and runs the actual HIA worker/port producers. Source bytes, physical
file custody and modes must remain unchanged.

Outputs are worker/certificate-worker.elf, port/certificate-port.elf, their
component metadata, mechanical-native producer sources and build.receipt.json.
Assembly/linker files are derivation inputs; delivered ELF bytes come from
actual HIA producer execution. The two mechanical authors also accept
--source-output to redirect generated source away from the frozen input.

## Qualification

The continuation_certificate_*_native.py tests under tests/hia_native cover
whole original arithmetic; typed/checkpoint projection; complete provider
results and Serde write boundaries; actual two-worker permits, cancellation,
both 30-second clock boundaries, reaping and EOF; complete from_value diagnostics;
native Value→100→104/105→101 with original SDK legacy/modern results; old input
boundary ±1, 40 MiB projection, SHA-before-budget and exact Value maximum; and
actual two-worker ownership with capacity, drop-retains-permit and lifetime
rejections. The ownership test uses qualification-only SIGSTOP after actual
CLOCK, then SIGCONT and real reaping. Production code has no such hold.

The Rust observer appends observation functions to the complete unchanged
provider prefix. Non-Object and malformed Value cases remain explicit upstream
domains, separately counted from actual native handler executions. No public
stdio or full Runtime coverage claim follows from these component tests.
