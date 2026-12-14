# Native HIA source-map indexed decoding, private ABI 1

This component parses the complete raw source-map JSON, validates declarations, traverses embedded indexed sections, decodes VLQ mappings and emits one flattened native container. All semantic decisions run in HIA. Python authors, builds and observes the component; the unchanged Rust implementation is a test oracle.

The component depends on **Hepta commit 09b54a915d22d268cb8912600b91783923da9c87** and the explicitly supplied development B3 compiler image, SHA-256 6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3. Compatibility with current Hepta main is not asserted. B3 remains a development compiler; this package does not grant a compiler or production loader qualification.

The semantic reference is Runtime commit 8da8ca25a59c186c155d9456ae17bd3836e53dd5. Original parser functions, content functions and test assertions are preserved byte for byte. The recipe and verifier check 13 original source/fixture files, the exact 110-package lock subset, original Cargo features, and all 23 original test names and passing results.

## Completed gate

438 raw JSON fixtures plus 22 private controls completed: **460 native calls**, **398 complete native/Core VM buffer comparisons**, and **439 actual original Rust requests**. The gate compared 136 successful maps, 221 JSON refusals with equal family and source position, 81 domain refusals covering all 34 semantic error codes, 32920 source rows, 32897 name rows and 200626 mapping rows. 62 explicit large/deep cases used Rust and native without a VM claim.

HIA source: 298147 bytes, SHA-256 **b3b077e8553ef07ce51e9a130e146120a25d6eff3d66dc7ebc6883df8e6862ee**. Native image: 342731 bytes, SHA-256 **a36af52afb92c3d07d10aabd3405dff4156d7b7f2663f76f37f3af94127fcab7**. The module has 81 functions, 1096 blocks and 5453 operations. Qualification report SHA-256: **c01d062eae0630fcfe14be6a837b5d5b3a24df93053b4c9d866e77afd613b6d8**.

The archived qualification binds every loaded Hepta author/build/Core VM helper to the official commit manifest. Every native observation retains its complete input, output, workspace, request, stdout and stderr. Original requests and full original responses are retained in compressed JSONL. The cases archive is lossless; it is not a digest-only replacement for execution evidence.

The corpus covers regular maps and indexed maps, struct object and sequence encodings, Unicode/escape handling, duplicate recognized fields including null, ignored extension values, typed recursion limits, original error ordering, depth 8/9, sections 256/257, global source/name 16,384/16,385, embedded lines 1,000,000/1,000,001, segments 200,000/200,001, generated lines 1,000,000/1,000,001 and map bytes 8 MiB/8 MiB + 1. Accepted results compare all source/name fields and content metrics, all sorted mappings and every mapping's section pointer. For content SHA-256 comparisons, the observer hashes each actual native-decoded content byte string in Python and compares that digest with the original Rust digest. Pipeline content hashing belongs to the separate HIA identity component. Every tested JSON refusal requires the same Rust diagnostic family and byte-derived source position.

The v2 image corrects typed-array and incomplete-struct-sequence trailing-comma classification discovered during indexed development. New fixtures distinguish typed arrays from ignored extension arrays. The separately published regular admission v3 component remains immutable; its previous gate retains its original, bounded corpus scope.

The corpus is finite. Full serde diagnostic prose, including floating-point rendering, is not implemented. Native refusals expose structured codes and locations. Report encoding, pagination, requested-position selection, request identities and public tool routing remain separate components. No source URL is followed, no source file is opened and no JavaScript is executed.

## Native algorithm and bounds

The first phase completes serde-compatible shape/type checking before any source-map domain check. Unknown values use their own iterative skip stack; their nesting and number magnitude are not incorrectly subjected to typed serde recursion or numeric conversion rules. Recognized structs and arrays account for the original 127 admissible typed containers. Member presence is recorded independently of Option values, so a first null still makes a repeated known member a duplicate.

The parser retains the first 257 map records and first 256 section records in preorder while continuing to validate all remaining input and count every member of each sections array. This bound preserves original observable domain behavior: decode_map adds an indexed node's entire sections-array length and refuses totals above 256 before entering any child. Every semantically reachable non-root map belongs to a section already charged to that total. A path to a discarded record therefore encounters the original section-budget refusal or an earlier original error first. Qualifying cases exercise truncation, nested/global quotas and later malformed JSON that must precede domain refusal.

The second phase uses an explicit DFS stack. Entry ordering is version, depth, file text, sourceRoot text, mixed-field checks and aggregate section count. Child ordering is URL presence, embedded-map presence, offset calculation, ordering/recorded-overlap checks, then the child map. An empty child preserves the previous nonempty maximum recorded position. A nonzero child-local line drops the parent's column; a zero line adds it with the original checked bounds. Section paths and local/global indexes are generated by HIA.

Leaf declaration checking and VLQ decoding preserve global counts. The module stages rows in workspace, then performs a stable native merge sort on 64-byte records containing the six mapping values and their section-pointer companion. It emits no partial success container on a domain or JSON refusal.

## Private binary interface

Every word is a little-endian u64. NONE is 2^64 - 1. All successful text pointers are offsets from the start of the output container, into its UTF-8 pool. Empty strings have real pointers with length zero; absent strings have NONE.

The input consists of 64 bytes followed by exact raw UTF-8 JSON:

| Word | Meaning |
| ---: | --- |
| 0 | ASCII SMIXIN01 |
| 1 | ABI version 1 |
| 2 | Exact JSON byte count |
| 3..7 | Reserved zero |

For n JSON bytes, let d = min(n, 16384) and m = min(n, 200000). Required workspace is:

    1327744 + 3*n + 73728 + 160*d + 128*m + 32768

An upper bound for successful output capacity is:

    256 + 160*d + 64*m + n + 32768

At exactly 8 MiB, these are 54,821,504 workspace bytes and 23,843,072 output bytes. Qualification adds explicit unchanged tails where specified. The component observer permits source up to 16 MiB, output up to 32 MiB and workspace up to 64 MiB, with read-only input, sealed RX image, inaccessible boundary pages, 384 MiB address-space and ten-second CPU limits. This is a separate application observer profile. The compiler's one-MiB guards remain unchanged.

The successful 256-byte header has 32 words:

| Word | Meaning |
| ---: | --- |
| 0 | ASCII SMIXOUT1 |
| 1 | Stage: 0 success, 1 JSON/type refusal, 2 source-map domain refusal |
| 2..5 | Error code, position, field/context, item; zero on success |
| 6..11 | Sources, names, mappings, sections, leaf maps, embedded source lines |
| 12 | Source-table offset, always 256 |
| 13 | Name-table offset |
| 14 | Six-value mapping-table offset |
| 15 | Parallel mapping-section-table offset |
| 16, 17 | UTF-8 pool offset and byte length |
| 18, 19 | Top-level file pointer or NONE and byte length |
| 20 | Whether the top-level sections Option is present |
| 21..31 | Reserved zero |

Source rows are 112 bytes, preserving the regular component's first 64 bytes:

| Byte | Meaning |
| ---: | --- |
| 0, 8 | Source name pointer or NONE, bytes |
| 16, 24 | Embedded content pointer or NONE, bytes |
| 32, 40 | Content line count, UTF-16 code units; zero when absent |
| 48, 56 | Ignored flag, global source index |
| 64, 72 | This leaf's sourceRoot pointer or NONE, bytes |
| 80 | Local source index within the leaf |
| 88, 96 | Section pointer and bytes |
| 104 | Reserved zero |

Name rows are 48 bytes: value pointer, bytes, global name index, local name index, section pointer, section bytes. Mapping rows remain 48 bytes: generated line zero-based, column, source index or NONE, original line zero-based or NONE, original column or NONE, name index or NONE. The parallel 16-byte row supplies its section pointer and length. Both mapping tables use the same stable sorted order.

Refusals publish only 256 bytes. Words 6..9 become expected-kind, found-kind, raw-value-start and parser-cursor diagnostics; words 10..31 are zero. JSON position is the consumed-byte position used to reproduce original line/column. VLQ error position is an offset into the decoded mappings string. Field ids 1..10 are the regular RawMap fields; 11..13 are section offset/map/url; 14..15 are offset line/column.

Codes 64..70 cover regular declaration and map-size refusals; 71..79 cover indexed depth, mixed fields, sections, URL, missing map, line overflow, one-based line representability, column overflow and overlap. Codes 129..146 cover the 18 original mappings error families. The complete code-to-original-message table is archived in evidence/qualification.json.

Output capacity below 256 returns 4294967294 unchanged. Invalid frames or UTF-8 return 4294967295 unchanged. Insufficient workspace or successful-result capacity returns 4294967248 and a 32-byte HGRWS002 descriptor: kind 1 workspace or 2 output, required bytes, zero. The remaining output stays unchanged.

## Reproduction

Use a fresh directory with the author/observer/oracle source files copied from this package, leaving generated-v2 and native-v2 absent. Supply the fixed Hepta09 checkout or official overlay and B3 explicitly. The sibling base oracle publication manifest is SHA-256 8a0b362c54f188e815ed3e352cc5ae24899da5ebd86e7f1d6fa8188a8a2c08f0.

~~~sh
python3 -I -B author_indexed.py --hepta "$HEPTA09" --output generated-v2
python3 -I -B build_indexed.py --hepta "$HEPTA09" --compiler "$B3" \
  --source generated-v2/source_map_indexed_v1.hepta --output native-v2
python3 -I -B build_indexed_oracle.py --recipe "$BASE_ORACLE_RECIPE" \
  --runtime "$RUNTIME_SOURCE" --cargo "$CARGO" --output oracle-fresh
python3 -I -B qualify_indexed.py --hepta "$HEPTA09" \
  --official-inputs evidence/official09-inputs.json \
  --oracle-build-manifest oracle-fresh/build/BUILD.json \
  --base-oracle-recipe "$BASE_ORACLE_RECIPE" --version v2 \
  --output qualification-fresh
~~~

The oracle builds offline and locked with Rust 1.95.0. Its path-sensitive fresh debug ELF is verified through the new build manifest and actual source/test/lock artifacts. No Rust ELF, Cargo target directory or cache is published. This component does not register a public route, replace the entire runtime or qualify deletion of the old stack.
