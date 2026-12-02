# Original Failure::wire - HREFWQ01 / HREFWR01

Status: the independent pure formatter is native-qualified by the exact original 1,440 requests, 1,456 observations, 67 controls and mandatory complete 27,330-frame readback. Public routing, whole Runtime, a complete NativeBuild and the independent Failure factories remain false. Full evidence is in qualification/rea_failure_wire/native-v2. This is a pure formatter with no filesystem, process, network, descriptor or registry effect. It does not resume the paused Btree v3 execution.

## Original semantic scope

The callee implements rea_contract::Failure::wire, wire_with_order, wire_with_text and target_meta. It preserves all four ElfEvidenceFailureOrder profiles from rea_contract_error_order.rs and the observable completed text of rea_response_encoding::write_json_view.

A string Failure is returned directly as text. Other Failure values are wrapped in an error object. An eligible object uses the exact original field order only when every nested object in the complete value has a recognized path and every actual key is in the declared order. Optional fields remain optional. A single unknown object shape or extra field rejects the entire order attempt and selects the complete serde fallback. No reordered prefix is published before this decision.

The four profiles are selected by the original code, operation, resource and boundary predicates:

| Profile | Predicate |
| --- | --- |
| 1 Input | invalid_request and inspect_elf_notes |
| 2 ELF budget | resource_constraint, inspect_elf_notes, file-size or capacity |
| 3 Response budget | resource_constraint, inspect_elf_notes or get_evidence_bundle, transport, reported_limits.boundary=mcp-response |
| 4 Unsupported view | unsupported_target and inspect_analysis_view |
| 0 Fallback | no original order or complete order validation failed |
| 5 String | Failure.0 is a string; its contents are the complete text |

Declared object orders match the complete original resolver. In particular, root fields are code, category, message, retryable, remediation, recovery and details. Input issue fields are path, reason, message, expected, minimum and maximum. Recovery objects are ordered only in the Input profile. Nested objects without a declared path trigger complete fallback, even if their keys look familiar.

Ordered numbers use the actual HIA rea_js_number callee and its actual numeric child. Fallback numbers retain the original canonical serde Number token produced by the owned Value decoder. Strings preserve UTF-8, controls and all JSON escaping. Output chunk boundaries are transport details; they do not change the completed original text. There is no new semantic string, object-member or tree-depth cap.

The emitted JSON is one complete CallToolResult with resultType=complete, a single text ContentBlock, isError=true, and _meta.provenance containing untrusted_content=true and source=analysis_target. The nested text bytes are compared exactly; the enclosing CallToolResult JSON value must match the original Rust result. wire_import and wire_overflow have separate selection logic and are not claimed by this entry.

The complete discriminator is the actual rmcp 3.9.0 CallToolResult serialization field, including for errors. It is not added by the reference observer. The original locked crate archive and its complete model.rs are retained and matched byte for byte. This field does not alter the separately defined original response measurement algorithm.

## Ownership and flat ABI

Entry uses the existing six machine arguments for:
entry(arena: readbuf, reply: mutbuf, workspace: mutbuf) -> u32.

The arena is the actual completed, sorted, exclusively retained owned Value from the bound decoder/finish pair. Its root is exactly the Failure.0 value. The arena, its actual backing mapping, all relevant code images and the private owner remain alive and immutable until the terminal response. This is not admission of arbitrary caller-authored or mutable node trees.

The arena header is HRAVDW01. Phase +40 is 4; pending RawValue depth +416 is zero. Used bytes are at +312; root is at +336. Nodes are 96-byte aligned records starting at 77,824, with the same kind/parent/next/child/key/scalar layout as the already qualified pure Input component. Kind 8 is a transparent retained RawValue alias. The original decoder owns duplicate-member resolution and stable key sorting.

## Request in workspace bytes 0..255

All words are little-endian u64.

| Offset | Value |
| --- | --- |
| 0 | HREFWQ01 |
| 8 | 1 start, 2 continue, 3 actual numeric ACK |
| 16 | sequence, 1 initially, then previous accepted sequence + 1 |
| 24 | reserved zero |
| 32 | actual arena root |
| 40 | same actual root; this entry formats the whole Failure.0 |
| 48 | actual arena used bytes |
| 56 | reserved zero |
| 64..191 | zero except for the complete 128-byte HRJSCR01 numeric terminal ACK |
| 192..255 | reserved zero |

Minimum arena length is 77,824; minimum output is 256; minimum workspace is 2,048. These are mechanical buffer minima. The first dynamic stack frame needs 2,112 workspace bytes. Additional 64-byte frames request growth as required; a growing caller preserves every existing workspace byte. It neither resets nor reconstructs private state.

Start requires zero context magic and zero ACK bytes. Continue and numeric ACK require exact context/root/used/next sequence and a nonterminal, nonfailed context. Growth replies consume an accepted sequence. A caller uses the next sequence after it grows the buffer. Capacity rejected before admission returns 0xfffffffe without an accepted sequence.

An actual completed HRJSCR01 ACK includes phase zero, its actual sequence (2 for zero, 3 otherwise), finite as_f64 bits, canonical length 1..32 and zero reserved/padding bytes. Zero has exactly canonical text 0. Only the verified private numeric dependency may supply it. Public JSON cannot supply this ACK or an arena offset.

## Response

The first 128 output bytes contain HREFWR01 and these u64 fields.

| Offset | Meaning |
| --- | --- |
| 0 | HREFWR01 |
| 8 | 0 terminal, 1 numeric continuation, 2 workspace growth, 3 continue/stream |
| 16 | accepted sequence |
| 24 | selected profile 0..5 |
| 32 | following payload length |
| 40 | required workspace bytes |
| 48 | number of previously published wire bytes |
| 56 | resolved Failure root |
| 64 | original actual arena root |
| 72 | original used bytes |
| 80 | actual numeric node, when applicable |
| 88..127 | zero |

Return is 128 + payload length. 0xffffffff is a private protocol/arena/ACK rejection. The caller never publishes bytes after such a rejection.

For phase 1, payload is the complete HRJSCQ01 start request, including the canonical serde Number token from the retained arena. It is sent only to the exact bound JS-number dependency and is not wire output. The caller drives the actual numeric dependency to its terminal response and returns its whole ACK via opcode 3.

For phases 0, 2 and 3, payload bytes continue the wire JSON at the reported offset. The caller appends every returned byte, including any bytes on a growth reply, then preserves the workspace and follows the phase. A phase 3 response may contain zero bytes while complete order validation or a bounded internal traversal step continues. No application data is discarded. The terminal may carry the last wire bytes. No later call is accepted.

A numeric continuation never mixes request bytes with wire bytes. If a numeric request is encountered after output was produced, that output is returned first; the next continuation returns the numeric request. Each response publishes at most 65,536 wire bytes. The original result has no new total-length cap.

## Private workspace

Offsets 256..2047 hold context, original root/used, order profile, traversal/render phase, numeric continuation, output offset and a pending literal/span. Offset 768 holds the verified 1..32-byte numeric canonical text after ACK; it does not overlap request or traversal state. Offset 2048 onward holds 64-byte traversal frames. Order validation and rendering reuse these frames sequentially.

The whole order validation pass emits no wire bytes. It validates every object path before the render pass. Its 4096-step continuation boundary limits one call's internal work and does not reject longer input or impose a tree cap. The renderer similarly continues across calls and preserves all state.

## Construction and qualification

scripts/author_rea_failure_wire.py is an explicit development author using the original clean d3e2 compiler source. It captures all source bytes before authoring, checks full original references, records complete compiler inputs and performs a textual assembly round trip. The generated HIA source contains the complete formatter; no Python formatter runs in the product.

The immutable originals are in authoring/rea_failure_wire_v1/originals. Twelve mechanics are reused as exact complete AST-identical functions from the already qualified Input source; their relation is recorded separately. This does not transfer Input's behavior qualification to the new formatter.

scripts/rea_failure_wire_cases.py preserves all 902 original Input mappings, selects every actual original failure and its already retained original wire, and adds explicit requests for all order profiles, unknown fields, nested fallback, string boundaries, numeric representations, duplicates and deep containers. It generates no semantic expected values. All new expected results must come from the original full Runtime observer's failure_wire operation.

The shared original fullcrate observer 6c5de9e4050d3622668180a3ed3bd4da2225544b737ec64790ab37e171b5d71e supplied the complete fixed original results. The later native-v2 proof preserves both original failed and successful construction/behavior/readback receipts; historical source-only flags are retained.
