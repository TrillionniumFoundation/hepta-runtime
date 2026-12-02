# Pure ELF input semantics — HREINQ01 / HREINR01

Status: the independent pure Input component is native-qualified by 902 fixed original Rust requests, 922 native observations, 87 controls and complete 10,462-frame readback. Public routing, Failure.wire and whole-runtime qualification remain **false**. Complete evidence is in qualification/rea_elf_input/native-v1; source-v1 retains the earlier source-only record. This component has no filesystem, process, network, descriptor, or registry effects. It does not resume or replace the paused Btree task.

## Original semantic domains

- Mode 1 implements `rea_elf_notes::Input::parse`: object admission; path issues; max_file_bytes default 67,108,864/range 64..536,870,912; max_entries default 32/range 1..256; sorted unknown keys; then Unix absolute-path admission only if the earlier issue list is empty.
- Mode 2 implements `rea_mcp_input::elf`.
- Mode 3 implements `rea_mcp_input::elf_ordered`, with an explicit optional array of argument-key strings. None and Some(empty) differ. Duplicate keys and omitted keys in that original order vector are preserved; it is not silently repaired into a permutation.
- MCP non-object arguments behave as an empty map. The MCP path type diagnostic precedes its original frozen length check, including length coercion after a type error. A coercion exception replaces accumulated diagnostics with the original string Failure.
- MCP unknown-key diagnostics omit `__proto__`; application unknown-key issues include it. No key normalization, path normalization, or input truncation occurs.

Original full sources and their whole hashes are stored beside the author in `authoring/rea_elf_input_v1/originals/source-manifest.json`. Failure bytes encode the original `Failure.0` JSON value, not a fabricated MCP wire envelope. The existing original wire projection remains a separate callee. Success in mode 1 exposes the original path and numeric values; MCP success is the original unit/true result.

## Flat ABI and retained ownership

Entry has the standard flat six machine arguments corresponding to:
`entry(arena: readbuf, reply: mutbuf, workspace: mutbuf) -> u32`.

The arena must be the actual completed, sorted, exclusively retained owned Value produced by the bound decoder/finish pair. It is immutable throughout this call sequence, including while numeric child continuations run. Its code, mapping, and private owner remain alive. This is not an admission API for arbitrary caller-authored node trees.

The arena header is HRAVDW01, phase at +40 equals 4, pending RawValue depth at +416 equals zero. Used bytes are at +312, actual root at +336. Nodes are aligned 96-byte records at or above 77,824: kind +0, parent +8, next sibling +16, first child +24, key offset/length +40/+48, scalar offset/length +56/+64. Kind 8 is a transparent owned RawValue alias. Kinds 0/1/2/3/4/5/6 are null/false/true/number/string/array/object.

The private caller supplies the selected raw Value node and optional argument-key array from this same owned arena. Neither node offsets nor numeric acknowledgements are accepted from public JSON. The raw node may be the arena root or the privately located raw subtree in an observer/request wrapper.

## Request area: workspace bytes 0..255

All words are little-endian u64.

| Offset | Meaning |
|---:|---|
| 0 | HREINQ01 |
| 8 | 1=start, 2=continue after growth/output, 3=actual numeric-child completion |
| 16 | Sequence, initially 1; every accepted subsequent call increments by one |
| 24 | Mode 1, 2, or 3 |
| 32 | Actual arena root, exactly arena +336 |
| 40 | Selected raw Value node |
| 48 | Actual used bytes, exactly arena +312 |
| 56 | Mode 3 optional argument-key array; zero means None; modes 1/2 require zero |
| 64..191 | Zero except opcode 3: the complete actual 128-byte HRJSCR01 terminal response |
| 192..255 | Reserved, all zero |

State starts at workspace +256. Start requires its magic word zero. Subsequent calls preserve all state bytes, grow by appending zero bytes when requested, and keep mode/root/raw/used/order descriptors identical. The minimum initial workspace is 2,048 bytes. The component reports its required workspace based on the actual raw object's member count; this is a growth request, not an application queue or input-size cap. Error records start at +2048 and retain order. The output buffer must contain at least 256 bytes. Each output chunk has at most 65,536 payload bytes, with no total-result truncation.

## Reply header: 128 bytes

| Offset | Meaning |
|---:|---|
| 0 | HREINR01 |
| 8 | 0=terminal; 1=numeric child required; 2=workspace growth required; 3=more failure bytes |
| 16 | Accepted request sequence |
| 24 | Mode |
| 32 | Semantic result: 0=success; 1=original Failure object; 2=original schema-exception string |
| 40 | Payload bytes following the header |
| 48 | Required workspace bytes |
| 56 | Error-record count |
| 64 | Path string node (success mode 1 only) |
| 72 | max_file_bytes (success mode 1 only) |
| 80 | max_entries (success mode 1 only) |
| 88 | Byte offset of this failure chunk in the complete failure value |
| 96 | Pending numeric node |
| 104 | Pending numeric purpose: 1=file bytes, 2=entries, 3=length coercion |
| 112 | Bound actual arena root |
| 120 | Bound used bytes |

A successful function return is 128 + payload length. 0xffffffff rejects the private frame/state; 0xfffffffe reports insufficient minimum buffers. Semantic input failures are terminal structured replies, not these mechanical codes. The caller must not publish partial failure chunks as a completed result.

For mode 1 success, resolve the returned path node's +56/+64 span in the retained arena. For modes 2/3 success the semantic result is true. Failure payloads across phase 3 and final phase 0 form one complete canonical JSON encoding of original Failure.0. Schema exception payload is the JSON string `"Cannot convert object to primitive value"`.

## Numeric continuation and original integer rules

Phase 1 payload is the complete HRJSCQ01 start request: magic, opcode 1, sequence 1, canonical Number-token length, then the actual token from the owned arena. Use the bound pure `rea_js_number.hepta` (whole source SHA a5aacbce6e941acdfc2b34ebafaca2e75889e4d18368e166458c43b358d7fdb4) and its real HSJVAL01 serde numeric child. This component does not replace as_f64 or shortest decimal conversion with Python.

After that child truly reaches a terminal HRJSCR01 response, copy its full 128 bytes to request +64. Zero uses actual child sequence 2; nonzero uses sequence 3. The private actor binds the child to this exact pending node/purpose and actual source/image. The HIA component verifies terminal phase, sequence, finite binary64 bits, padding, and zero result shape. Its integer/fraction/range decisions use those binary64 bits.

The application parser has no MCP safe-integer check; MCP checks integrality first, then ±9,007,199,254,740,991, then each field's own lower/upper limit. Both preserve signed zero behavior. Cast and u32 projection remain application-only and cannot turn a field error into acceptance.

## Frozen length coercion

Only an object's own length property enters original ToNumber logic. Arrays encountered inside this coercion are scanned for any own toString object before deciding even a known-NaN multi-element array. Other object properties are not recursively coerced. A path array's direct length check uses the array length, without entering this ToNumber scan.

String lengths use UTF-16 code units. String-number coercion uses the exact original ECMAScript whitespace set, the explicit three Infinity spellings, ASCII radix syntax, and the original decimal_syntax guard before Rust parse. inf/INF/infinity, NEL, signed radix forms, and malformed exponents therefore do not acquire a broader host-parser interpretation.

The only required string numeric predicate is >=1. For positive valid decimal strings, the HIA implementation compares the exact digits to the binary64 rounding midpoint 1−2^-54, with ties rounding to 1. It does not compare against mathematical 1 or truncate to a fixed prefix. Arbitrarily long exponent/digit strings are inspected; saturation of exponent magnitude is only beyond the number of input characters, which cannot change this predicate. Radix strings require all digits valid and a nonzero value. Negative values, negative zero, NaN-shaped syntax, empty strings, null, joined booleans, and empty arrays do not pass >=1. Number Values use the actual numeric continuation.

## Planned comparison inputs

`scripts/rea_elf_input_cases.py` only constructs inputs. It supplies no semantic expected results. Its requests exactly match the complete original Rust observer:
`{"op":"input","raw":VALUE}` and `{"op":"mcp_input","raw":VALUE,"argument_keys":[...]}`.
Missing or non-array argument_keys maps to original None; [] maps to Some(empty). Original failure comparison includes error.0 and the unchanged original wire projection. Only literal LF is a record delimiter; U+2028 and U+2029 stay inside JSON strings.

The source candidate must still pass actual original differential behavior, grow/output/ACK lifecycle controls, and the later public/whole integration. No such result is claimed by author generation.
