# Private Python JSON grammar owner

This component supplies a bounded HIA implementation of the JSON acceptance and text-fallback decision used by the original network collector's `run()` function. It also removes the minus sign from accepted **integer** `-0` tokens. It is a private component: `network_inspect` remains unregistered, the remote Python collector remains required, and no installed, production, whole-runtime or legacy-removal qualification is granted.

The original reference is `src/mcp/runtime/inspect.rs`, 21,176 bytes, SHA256 `be9416a05d0a48ae63665ff3d2cca6f84bb4fb7231e8159754dba0d66b396aa2`. The unchanged `run()` function is extracted as an AST, with only its subprocess call replaced by a fixed fixture. No operating-system command, SSH collection or production service is exercised by these tests.

## Implemented behavior

The owner validates complete strict UTF-8, applies Python's outer `str.strip()` whitespace rules, and recognizes JSON objects, arrays, strings, literals and number syntax. It accepts Python's `NaN`, `Infinity`, `-Infinity` extensions and escaped lone surrogates. Raw surrogate UTF-8 is rejected as an invalid private input frame. JSON interior whitespace remains limited to space, tab, CR and LF.

The request explicitly supplies the integer conversion digit limit: zero means unlimited; otherwise it must be at least 640. Integer digits are counted without the sign. Decimal fractions and exponents do not use this integer limit. An accepted integer `-0` becomes `0`; floating forms such as `-0.0`, `-0e0`, `1e-0` and `-0.5e-0` are preserved byte for byte. Strings are never rewritten.

This is **not a Python Value constructor**. The accepted payload is stripped source text with only integer negative-zero normalization. Duplicate-key resolution, final Unicode Value construction, float conversion/serialization and the final outer Rust `Value` remain separate work. The nonfinite field records an accepted nonfinite **lexeme**, not a property of the final Value: `{"a":NaN,"a":1}` can erase that value, while `1e400` contains no named nonfinite lexeme but overflows to infinity in Python.

## Capacity is not Python fallback

The native depth limit is a working-stack budget. If the next container would exceed it, status **2, unclassified** is returned with the complete stripped input, no normalization, and cleared zero/nonfinite fields. This result must not be consumed as an original Python text fallback. A caller can retry with a larger native budget or retain the original implementation.

The separate original-profile observation found a transition at depth **57,976** for arrays, objects and alternating containers in one isolated Python 3.14.4 process, despite `sys.getrecursionlimit()` being 1,000. It used 132 original-function observations and repeated each transition neighborhood twice. That observation is tied to the recorded interpreter, selected standard-library files and module-loop call context. It neither proves the actual SSH bootstrap boundary nor seals every transitive dependency. Neither 57,976 nor 1,000 is hardcoded as native policy. The first profile attempt, which assumed a transition near 1,000, failed and remains recorded.

## Private ABI

All integers are unsigned little-endian 64-bit words unless stated otherwise. The exported application entry accepts read-only input, mutable output and mutable workspace views; its return is a 32-bit value.

Request:

| Offset | Field |
|---:|---|
| 0 | Eight bytes `NINPYQ01` |
| 8 | Version, 1 |
| 16 | Integer digit limit: 0 or at least 640, less than `0xffff0000` |
| 24 | Native depth capacity: at least 1, less than `0xffff0000` |
| 32 | Exact following UTF-8 byte length |
| 40 | Complete input text |

Successful response:

| Offset | Field |
|---:|---|
| 0 | Eight bytes `NINPYR01` |
| 8 | Version, 1 |
| 16 | Status: 0 accepted bounded grammar; 1 syntax/integer-limit fallback; 2 unclassified depth capacity |
| 24 | Payload byte length |
| 32 | Maximum container depth actually visited before returning |
| 40 | Removed integer `-0` token count, accepted status only |
| 48 | Named nonfinite lexeme observed, accepted status only |
| 56 | Reason: 0 accepted; 1 syntax; 2 integer digit limit; 3 native depth capacity |
| 64 | Normalized accepted text, or unchanged stripped text for status 1/2 |

The return count equals 64 plus payload length. The input and unused output tail remain unchanged. Workspace requires `64 + 8 * depth_capacity` bytes; the implementation clears its header and writes only visited stack slots. It does not promise to preserve the used workspace on ordinary classification or output growth.

Output shorter than 64 bytes returns `0xfffffffe` without mutation. Invalid frames or UTF-8 return `0xffffffff` without mutation. Capacity growth returns `0xffffffd0` and writes a 32-byte `HGRWS002` record: kind 1 workspace, kind 2 output, or kind 3 arithmetic/domain overflow, followed by exact requested bytes and a zero reserved word. Workspace growth does not mutate workspace. Output growth can follow parsing and therefore can mutate used workspace. The remainder of the output is preserved.

## Actual validation

The fixed development B3 compiler produced:

| Artifact | Bytes | SHA256 |
|---|---:|---|
| HIA source | 75,812 | `b6af3381a8fab306c150f4207fa4efbc59bb58000032389a2d1e640eae573bcc` |
| Native image | 114,631 | `8df5522c6c485fc252d7e420999764e36bf6b2a6c5cd74159b7efcfe6942e1a9` |
| Compiler image | 646,696 | `6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3` |

The qualification completed **443 actual native calls**, all compared to IndependentMachine return values and complete output/workspace buffers. Of these, **374 distinct text/policy inputs** also compare the unchanged original Python predicate and expected payload: 153 accepted and 221 fell back. Accepted grammar tests reach depth 64. **151** accepted cases additionally rerun the original function on normalized text and compare the original serialized Value. The two depth-64 cases omit Value serialization, and do not receive that additional claim. Six cases restore the exact previous nonzero buffers into separate guarded native processes; this does not claim reuse of the same physical allocation.

The remaining 69 native calls test the private frame, UTF-8, growth, depth-refusal and reused-buffer contracts. These calls are explicitly separated from original collector equivalence. Sixteen optimized-Python attempts (`-O`, `-OO` and the two `PYTHONOPTIMIZE` values across four current development entry points) were rejected before output creation.

Independent review identified an unqualified predecessor's bug: its renderer treated the exponent suffix in `1e-0` as an integer token. The final owner limits rewriting to actual value starts and returns the renderer's actual byte count. The qualifier checks the header/count invariant, exact payload and entire tail for these exponent cases and nonzero-buffer continuation. No predecessor build received native qualification, and no earlier receipt was rewritten.

The current build fixes both the imported text-owner source and its exact composition/alias tuple, plus the immediate authoring support source. Receipts record selected additional dependencies before and after execution. `complete_transitive_dependency_seal` remains false. B3 and all results remain development-only.

## Reproduction

Use an isolated Linux x86-64 checkout with the pinned development compiler. The text owner and guarded application observer are already provided by the sibling collector/chain components. Each output directory must be new.

```sh
python3 -I -B build.py \
  --runtime /path/to/hepta-runtime/hia \
  --hepta /path/to/Hepta \
  --compiler /path/to/B3.image.bin \
  --text-owner ../collector-primitives-v1/generated-v1/network_text_v1.hepta \
  --output /new/json-build

python3 -I -B profile_v2.py \
  --oracle original_oracle_v2.py \
  --original /path/to/hepta-runtime/src/mcp/runtime/inspect.rs \
  --output /new/original-profile

python3 -I -B qualify.py \
  --hepta /path/to/Hepta \
  --build /new/json-build/RESULT.json \
  --original /path/to/hepta-runtime/src/mcp/runtime/inspect.rs \
  --oracle original_oracle_v2.py \
  --profile /new/original-profile/RESULT.json \
  --probe ../chain-v1/continuation_probe_v2.py \
  --output /new/json-qualification
```

The qualification directory retains exact fixture requests, original outputs, guarded native requests, buffer snapshots and observer receipts. The committed receipts include the full qualification report and original request/response JSONL; the much larger deep-profile request/response logs are identified by hashes in its report and retained with that isolated run. No command execution, OS text decoding, thunderbolt collection, real SSH chain, public registration or service activation is qualified by this package.
