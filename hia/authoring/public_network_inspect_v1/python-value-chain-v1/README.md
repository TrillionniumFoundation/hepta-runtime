# Private network Python Value composition

This package verifies actual HIA Value construction after the network collector's JSON-or-text decision. It connects the published HIA classifier, the published HIA text quoting owner, a new strict UTF-8 to UTF-32 wire owner, and the repository's retained CPython 3.14 Value owner. The final serialized data, its Python type and its truth value are compared against the unchanged original `NETWORK_CODE.run()` function.

The retained Value source is reused byte for byte. Its earlier generation or qualification metadata is not transferred to this run. The source was compiled with the same explicitly developmental B3 compiler and its image was actually executed here.

`network_inspect` remains unregistered. The remote Python collector, operating-system text decoding and real SSH collection are still outside this qualification. The Python test driver currently dispatches child calls; a single HIA actor for that dispatch is separate work. No installed, production, whole-runtime or old-stack-removal qualification is granted.

## Native data path and original reference

For each admitted fixture, real native children execute in this order:

1. The HIA classifier validates UTF-8, strips Python outer whitespace and makes the JSON grammar/integer-limit decision. Accepted integer `-0` is normalized; floating exponents and strings are preserved.
2. For original JSON failures, the HIA text owner quotes the complete stripped text as a JSON string. This is an actual native call, not Python Value construction in the dispatch driver.
3. The HIA wire owner converts the complete JSON text to the retained Value owner's exact UTF-32LE request for operation 3.
4. The retained HIA Value owner parses, resolves duplicate keys, constructs values and serializes them with the original sorted ASCII JSON conventions.

Successful grammar therefore has child sequence `classifier, wire, value`; text fallback has `classifier, text, wire, value`. The exact bytes emitted by one native child are used as the next child's input. The driver uses Python encoding and JSON operations only to construct independent expected bytes and execute the original oracle.

The reference is `src/mcp/runtime/inspect.rs`, 21,176 bytes, SHA256 `be9416a05d0a48ae63665ff3d2cca6f84bb4fb7231e8159754dba0d66b396aa2`. The unchanged `run()` AST is executed with only its subprocess call replaced by a fixed fixture. Oracle v3 extends the earlier observer to report sorted JSON for fallback strings, and to report the original Value's type and truth. It does not change `run()` or execute any OS command.

## Actual qualification

The completed run executed **1,622 native calls**. Every return value, complete output buffer and complete workspace buffer was compared against IndependentMachine. **448 full data paths** were also compared against the original Python result: 228 accepted JSON and 220 text fallbacks.

| Native child | Actual calls |
|---|---:|
| Classifier | 449 |
| Text quoting | 220 |
| UTF-8/UTF-32 wire | 475 |
| Retained Value owner | 478 |

The full paths account for 1,564 calls. The remaining 58 calls cover private wire/Value framing, capacity boundaries, restored nonzero buffers and a classifier depth-capacity refusal that invokes no Value child. Private ABI cases do not claim original collector equivalence. The restored buffers are byte exact in separate guarded processes; no physical-allocation reuse is claimed.

Coverage includes duplicate keys with escaped-equivalent names, erased and retained NaN/Infinity values, erased and retained lone surrogates, Unicode key ordering, astral surrogate pairs, integer negative zero, floating negative zero, exponent `-0`, large integers, subnormal and extreme binary64 values, 64 deterministic binary64 candidates, long decimal overflow, and full text fallback. The final payload must match `json.dumps(data, sort_keys=True, ensure_ascii=True)` byte for byte, together with the native frame's original type and truth fields.

This qualification fixes the original integer digit policy at **4,300** and the native parse/encode budgets at **128**. Its original deep-container cases reach depth 63. Fifteen cases from the earlier classifier corpus are explicitly omitted: alternate 0/640-digit policies and the two depth-64 cases whose earlier oracle intentionally omitted Value serialization. The full omission list is in the report. The original C-stack/resource exception boundary is not qualified or replaced by those native budgets.

Twelve optimized-Python attempts across the three current development entry points were rejected before output creation. B3 remains development-only, and the native application observer retains its 10-second CPU limit and guarded buffers. The final IndependentMachine step limit is 64 million.

## Exact artifacts

| Artifact | Bytes | SHA256 |
|---|---:|---|
| New HIA wire source | 19,970 | `cb91fe49d5f328bae6d758487b8688bca99de6d24c9f59743ae59431a21fbc58` |
| Wire native image | 23,518 | `bc1c6f3d9fbac2592160d87fbcd2db69a40f4ce69e545367517daec1f35ed908` |
| Retained HIA Value source | 340,459 | `23b1f1117f15e303526402c75fa0fa43f354ac98823d1b88fe282c152be1bbc2` |
| Value native image | 474,342 | `a1515929ce47eba3211d0895d977e2239110081cad949f3fe6f85dd0386cac42` |
| Full qualification report | 2,054,967 | `6f8857ee6c34876dba13fbd46e11251eb30b62afef8d28fc88f5b5c0f659d011` |

`SOURCE_INPUTS.json` binds the retained source and composition to their exact repository paths and Git blobs. The source is not duplicated in this package. Immediate producer inputs and selected observer dependencies were captured and checked again after execution. This is not a complete transitive dependency seal or a claim about all in-memory modules.

## New wire ABI

The application entry accepts separate input, output and workspace views and returns a 32-bit value. All fields below are unsigned little-endian 64-bit words.

| Offset | Request field |
|---:|---|
| 0 | Eight bytes `NINPVQ01` |
| 8 | Version, 1 |
| 16 | Native parse budget, 1–20,000 |
| 24 | Native encode budget, 1–20,000 |
| 32 | Exact following UTF-8 byte length |
| 40 | Complete JSON text |

The output is the retained `HPYJSQ01` frame: operation 3, primary UTF-32 code-point count, zero auxiliary count, supplied parse/encode budgets, zero comparison budget, exact UTF-32 byte length, then complete UTF-32LE bytes. At most 8,388,608 code points are admitted, matching the retained child. No BOM detection, stripping or OS decoding occurs here. Input validation and capacity measurement precede output mutation. Workspace is untouched.

Invalid framing or UTF-8 returns `0xffffffff`; output capacity below 64 returns `0xfffffffe`, without mutation. Insufficient output returns `0xffffffd0` with the 32-byte `HGRWS002` growth record and exact required bytes. The unused output tail remains unchanged. The retained Value owner keeps its original ABI: an arena guard of `16480 + 72 * codepoints`, `0xfffffffd` for insufficient workspace, and `0xfffffffe` for insufficient output. Those original return values are tested and are not relabeled as exact-size growth records.

## Preserved failures

The first qualification attempt completed 864 native child calls, then the independent VM reached its 8-million-step limit before the Value call for the 4,301-digit decimal-overflow case. That attempt failed and is not included in the successful 1,622-call count. Only the observer budget and its report fields changed afterward; native sources, images and the original oracle did not change.

A subsequent launch used an incorrect classifier corpus directory and failed before native execution. Its exact request, terminal state and traceback are retained. The final launch corrected that path, completed the entire corpus, and published a durable exit-0 result. No failed receipt was overwritten or treated as successful.

## Reproduction

Build with the pinned B3 image and the retained files named in `SOURCE_INPUTS.json`. Use fresh output directories. The classifier and text build reports must refer to their exact published sources and actual images; their application calls are executed again in this qualification.

```sh
python3 -I -B build.py \
  --runtime /path/to/hepta-runtime/hia \
  --hepta /path/to/Hepta \
  --compiler /path/to/B3.image.bin \
  --text-owner /path/to/network_text_v1.hepta \
  --value-owner /path/to/retained/json-value.hepta \
  --value-composition /path/to/retained/composition.json \
  --output /new/value-build

python3 -I -B qualify.py \
  --hepta /path/to/Hepta \
  --build /new/value-build/RESULT.json \
  --classifier-build /path/to/classifier/RESULT.json \
  --text-build /path/to/collector/RESULT.json \
  --input-corpus ../python-json-classifier-v1/receipts/original.request.jsonl \
  --original /path/to/hepta-runtime/src/mcp/runtime/inspect.rs \
  --oracle original_oracle_v3.py \
  --probe ../chain-v1/continuation_probe_v2.py \
  --output /new/value-qualification
```

Exact original request/response JSONL and the complete qualification report are committed. Per-call native requests, input/output/workspace snapshots, independent VM snapshots and guarded observer receipts remain in the isolated qualification directory and are identified by the report. Real command execution, SSH/config binding, remote platform selection, thunderbolt collection and the original OS/resource exception domains remain open.
