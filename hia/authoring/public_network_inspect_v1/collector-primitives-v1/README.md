# Native network text and fixed-command components

This directory implements two private HIA components from the original network collector: complete text stripping and JSON string emission for valid UTF-8, and the exact fixed command catalog with its original output field names.

Both components were compiled by the pinned development B3 compiler and executed in 457 native calls. Of those calls, 454 also compared complete output and workspace buffers with the independent HIA machine. Three larger observations used actual native execution and the original Python/Rust references without the independent machine. Twelve optimized-Python entry attempts were rejected.

The public `network_inspect` route remains unregistered. These pure components execute no remote commands. Original OS decoding, Python JSON-loads fallback, Thunderbolt collection, actual platform discovery and complete remote integration remain open. None of the observations grants installed, production, cold-compiler, whole-runtime or old-stack-removal qualification.

## Original source boundary

The reference is `src/mcp/runtime/inspect.rs` at Runtime `d9f443d67f24b74e30ed2d16e43dfd6e0893cd81`: 21176 bytes, SHA256 `be9416a05d0a48ae63665ff3d2cca6f84bb4fb7231e8159754dba0d66b396aa2`. Its exact 1428-byte `NETWORK_CODE` has SHA256 `42823baa447bae2db9d8b5dfcc14de50e33d3dc2b7dac6d0e1e2689d516a8c64`.

`reference.py` reads that pinned source and extracts its original AST expressions `p.stdout.strip()` and `p.stderr.strip()`. Qualification executes those original expressions on controlled strings; it does not invoke the collector or substitute a second implementation of stripping. The fixed commands, their order, their output field names and their ten-second per-command timeout are extracted from the same original AST.

JSON string bytes are compared with the existing original Rust oracle using the locked Runtime serde_json/rmcp dependencies. The Rust binary is 1643560 bytes, SHA256 `263e075fe50621b5985ee8a899db5ef75ef0bf47fc1e9bf0ab91b7263274796c`. This oracle emits its actual compact JSON representation, so quotation is not checked only against another authoring implementation.

## Native text component

The private request is `NINTQ001` plus three little-endian u64 values: version 1, operation and input byte length, followed by the complete UTF-8 input. Operations are:

1. Return the original Python-stripped text as UTF-8 bytes.
2. Strip using the original Python semantics, then emit a canonical JSON string.
3. Emit a canonical JSON string without stripping.

The response is `NINTR001`, version 1, operation and payload length, then the complete payload. The return value is the complete response byte count.

The input is validated completely before writing output. Invalid UTF-8, malformed frames, unsupported operations and length disagreement return `0xffffffff` without changing output or workspace. An output smaller than the 32-byte header returns `0xfffffffe`. Growth returns `0xffffffd0` and the existing `HGRWS002` growth record with an exact required size. Output tails remain unchanged, and this component leaves the entire workspace untouched.

The implementation covers Python's 29 whitespace codepoints, including U+001C through U+001F. It validates UTF-8 continuation widths, overlong encodings, surrogate encodings, truncation and values above U+10FFFF. JSON emission preserves valid non-ASCII UTF-8 and implements exact quote, backslash and ASCII control escaping. It measures the full result before writing and never truncates text.

This component accepts already decoded valid UTF-8. It does not qualify the original subprocess locale/default decoder or the error text produced by a decoding failure. Its INVALID result is a private input-domain refusal, not a replacement claim for an original remote exception result.

## Native command catalog

The request is `NINCPQ01` plus version 1, platform kind and a zero-based command selector. Kind 1 selects the original Linux branch; kind 2 models the original non-Linux branch used for Darwin.

| Platform branch | Field | Exact argv |
| --- | --- | --- |
| Linux | links | `ip -j link` |
| Linux | addresses | `ip -j address` |
| Linux | routes | `ip -j route show table all` |
| Linux | listeners | `ss -H -lntup` |
| Darwin branch | interfaces | `ifconfig -a` |
| Darwin branch | routes | `netstat -rn` |
| Darwin branch | listeners | `lsof -nP -iTCP -sTCP:LISTEN` |

The 64-byte `NINCPR01` response header contains version, platform, selector, command count, timeout 10, argument count and body size. Body records are the original output field name followed by each fixed argument; each record has a little-endian u64 byte length, exact bytes and a NUL terminator. The catalog accepts no caller-supplied command or argument.

Malformed input and out-of-range selectors are rejected without mutation. Exact capacity, one-byte-short growth, short-header refusal and untouched tails are verified for all seven commands. This catalog records the original ten-second budget; an actual process owner must enforce it and preserve the separate twenty-five-second outer Runtime budget.

The original helper selects its branch using remote `sys.platform`. The preceding private wire records configured platform information. Actual platform discovery and agreement with original behavior remain an explicit integration gate; these fixtures do not prove that relationship.

## Exact source and image identities

| Component | HIA bytes | HIA SHA256 | Native image SHA256 |
| --- | ---: | --- | --- |
| Text | 27438 | 57cf0b3545ad7cd48ad0620a05da0b71d7a8528f6fe01e33269b275047b2a86e | f2947dabcb90da88c8cdabc8536495678fe07a8c6af301af6d647fbadba52014 |
| Catalog | 42117 | c9bdcd5f90778b8a10d97bfd4d3369ccdc1c2596f67529f66aedf6d8086a3a9a | 6e7b145460c264280d2be9fb8306f62f7f3390335b047fef71f5e4eaa24827aa |

B3 remains the 646696-byte development compiler with SHA256 `6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3`. Its Python B0 seed boundary and lack of production qualification remain explicit. Generated compositions preserve authoring-stage observations; later native execution is recorded separately.

## Validation and retained evidence

The exact 352094-byte qualification report is `receipts/native-equivalence.json`, SHA256 `86b78e569ab541a06183879200d637ab9a9ec16fde03d7b3dcf44ec896c8d4c3`. It records 457 native calls, 454 independent-machine comparisons, 104 small text values, 121 distinct original Rust string observations and 12 optimized-entry refusals.

Cases include every Python whitespace character, all ASCII controls in interior text, UTF-8 width boundaries, non-whitespace neighbors, noncharacters, astral Unicode, deterministic mixed strings, malformed UTF-8 and malformed frames. A complete larger Unicode output is compared with the original references. A 200000-byte NUL string is measured completely, producing the exact 1200034-byte required response size instead of truncation. A five-step buffer sequence verifies valid output, invalid-input refusal, growth, empty text and subsequent quotation with exact restored nonzero buffers.

The guarded native observer is the already published `../chain-v1/continuation_probe_v2.py`. It loads the actual image through sealed executable memory with guard pages and a read-only source. Each native call verifies the complete output, its tail, the complete untouched workspace and immutable source. Cross-call state is restored byte for byte; the receipt does not claim that separate native subprocesses share physical buffers.

Build job `1a2736ff15b-10ced-17203` and qualification job `1a27373ee4a-10ced-1725c` both ended with exit 0, confirmed terminal publication and complete durable logs. Raw requests, initial/result buffers and original Rust JSONL are retained under:

`/home/qq/hia-runtime-network-8a2b/network-collector-v1/native-qualification-v1`

## Reproduction

Use a Runtime source containing the pinned original and a reviewed Hepta source tree. Use fresh output directories:

```text
python3 -I -B build.py --runtime RUNTIME_REPOSITORY/hia --hepta HEPTA_SOURCE --compiler PINNED_DEVELOPMENT_B3 --output NEW_BUILD_DIRECTORY
python3 -I -B qualify.py --hepta HEPTA_SOURCE --build NEW_BUILD_DIRECTORY/RESULT.json --oracle ORIGINAL_RUST_ORACLE --original RUNTIME_REPOSITORY/src/mcp/runtime/inspect.rs --probe ../chain-v1/continuation_probe_v2.py --output NEW_QUALIFICATION_DIRECTORY
```

`build.py`, `reference.py` and `qualify.py` reject optimized execution before imports. The qualification separately tests -O, -OO and both PYTHONOPTIMIZE settings for each entry. Existing durable job identities and output directories must not be replayed.

The remaining work is enumerated in `remaining-collector-owners.json`. In particular, directly using a Rust JSON parser's failure as the original Python string fallback needs a separate equivalence proof. This change implements the text and command owners and preserves that unresolved boundary.

## Independent evidence review

All fourteen file identities and all 457 distinct observation labels were independently checked after qualification. The three observations without independent-machine comparison are `large-complete-unicode-native-original`, `large-complete-measure-native-original` and `reused-nonzero-buffers-2`; the last also measures the large NUL input. The Rust JSONL input was independently reconstructed as 1,799,820 bytes, SHA256 `9f1802d2a10079850f84f946230b6e6fca60f45e4445886741944f1fe55e8da8`, matching the retained report.

The original report's per-observation `original_semantics_full_output_and_tail_exact` field is also set for malformed private protocol inputs. For those rows it denotes the private expected refusal, not an original collector input-domain equivalence claim. The supported totals remain 457 native ABI observations, 454 complete VM comparisons and 121 distinct original Rust string inputs. Rust canonical JSON spelling is not a claim of byte identity with the original Python collector's `ensure_ascii=True` wire spelling.

The input lists seal the generated HIA, actual images and observed references; they do not seal every transitive authoring, assembly or VM implementation dependency. In the text composition, the `operations` field is the list of three operation names, not an instruction count. These development records do not establish a complete reproducible-build or cold-compiler qualification. Raw per-call native buffers, receipts and original Rust stdout remain at the remote evidence path above; the committed report retains their hashes rather than embedding every raw file.
