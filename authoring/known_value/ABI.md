# Shared known-Value formatter (reserved public slot 114)

This pure HIA leaf serializes values already admitted by the original Value domain. It performs no business action, has no filesystem or process access, and calls no Rust or Python at runtime. The compact representation adapter does not interpret the private RawValue key: it remains an ordinary object member. Original raw Value/Map admission is observed separately by the locked Rust qualification observer.

## Production callable

Use native/known_value_json.hepta, compiled normally with the exact repository NativeBuild and existing batch-plan.v1 buffer profile. Six-buffer ABI is unchanged. The logical input is a 64-byte header followed by a complete known JSON value:

| Offset | Value |
| --- | --- |
| 0 | Eight bytes HJVJQ001 |
| 8 | u64 version 1 |
| 16 | u64 format: 0 compact, 1 pretty |
| 24 | u64 byte length of the following known compact value |
| 32, 40, 48, 56 | Reserved u64 zero |
| 64 | Complete known value bytes |

All words are little endian. The input extent must equal 64 plus the declared length. Arrays, objects, scalars, strings, and finite numeric Values retain the original semantics. Object members are sorted by decoded UTF-8 keys; duplicate keys are refused. Numeric words are checked with the entire original classifier and shortest formatter, then copied unchanged. This is a known-Value boundary: noncanonical or nonfinite number words are refused, rather than assigned a new Value meaning.

The output raw return is **64**, even when a payload follows:

| Offset | Value |
| --- | --- |
| 0 | Eight bytes HJVPRS01 |
| 8 | Original format 0 or 1 |
| 16 | u64 complete JSON payload length |
| 24 | u64 node count |
| 32, 40, 48, 56 | Reserved zero |
| 64 | Original-format complete serialized JSON bytes |

The engine must deliver the actual extent **64 + u64(output + 16)**. It must not deliver only the raw return value or use the different HRTCRS01 payload offset 40.

Growth uses original HGRWS002, raw 0xffffffd0, a 32-byte header with kind 1 workspace / 2 output at offset 8, exact needed capacity at offset 16, and zero at offset 24. Restart this stateless formatter with the same complete input after providing the requested buffer. Other returns: 0xffffffff invalid known input; 0xfffffffe output cannot hold the 32-byte control header; 0xfffffffc arithmetic/resource overflow. Invalid inputs publish no output bytes.

There is no added 8 MiB byte limit or 127-level Value recursion limit. Traversal and key sort are iterative; numeric, quoting, UTF-8, and parser helper closures preserve complete inverse source proofs. The existing native build buffer profile still bounds physical allocations.

## Retained graph domain

HJVGRQ01 remains the complete original graph domain in the same callable, selected by its existing magic and unchanged entry clone. A 64-byte header contains version, format, node count, root index 0, data length, and two reserved zero words; it is followed by preorder 64-byte node records then UTF-8 data. Kinds are null, bool, signed bits, unsigned, finite f64 bits, string, array, and object. The full node layout is recorded in native/known_value_graph_composition.json.

HJVGKQ01 retains the explicitly trusted already-known numeric-word graph domain and kind 8. Its words must already be canonical from the original serializer; the production compact adapter validates that condition before constructing them. Neither graph domain invokes RawValue deserialization.

## Normal authors and qualification

Run author_value_graph.py with --runtime ROOT --hepta EXACT_COMPILER_SOURCE --output NEW_DIR and compare both generated graph files to native/. Then run author_value_json.py with the same options and compare both generated successor files. These authors prove every imported transitive helper and the complete original graph entry/body inverse, without modifying any predecessor source.

build_original_graph.py with --runtime ROOT --output NEW_DIR copies the original exact Cargo manifest and lock and builds the small observer normally with cargo build --locked --offline --release. This Rust executable is qualification only.

known_value_graph_native.py with --manifest MANIFEST --oracle ORIGINAL_ELF --output NEW_DIR exercises all 22,672 original input cases, including all original numeric and RawValue/Map admission cases. Run this gate for both the graph and the successor to preserve the entire predecessor domain.

known_value_json_native.py with --manifest SUCCESSOR_MANIFEST --retained GRAPH_GATE_DIR --output NEW_DIR compares every retained original known result in both modes, plus reversed object member order, invalid inputs, and complete buffer boundaries. It binds the original input/output corpus hashes and keeps original admission refusals separate. The qualified graph run also supplies deep Values that were constructed directly, without a raw parser depth limit.

Slot 114 is a shared formatter dependency. These component gates do not qualify Process 109/110 or Host 108 business by themselves.
