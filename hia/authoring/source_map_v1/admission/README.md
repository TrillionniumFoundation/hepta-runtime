# Native HIA regular source-map admission, corrected revision v4

This component parses raw UTF-8 JSON and emits regular source-map declarations through a private binary ABI. JSON scanning, Unicode decoding, typed fields, recognized duplicates, ignored extension values, declaration quotas, ignore-list selection and embedded-content metrics execute in HIA. Python authors checked assembly and observes executions; Rust is an independent original-code oracle.

The fixed dependency is **Hepta 09b54a915d22d268cb8912600b91783923da9c87** and the existing development B3 compiler image, SHA-256 **6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3**. This package does not assert compatibility with a moving Hepta main branch. It registers no public route and grants no production activation or original-runtime retirement.

## Frozen implementation and evidence

The final HIA contains 38 functions, 718 blocks and 3,359 operations.

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| generated-v4/source_map_admission_v1.hepta | 184787 | c5d713396ca7f1bdeccbe23589e102a20a89d014e7a0aca6a35f85f8164553e9 |
| native-v4/source-map-admission.image.bin | 210941 | b4c8f9d227948d6e80c5a06f41ce7fd1decdf61a71f4761c9c0b38f52ca39689 |

The complete gate records **305 native admission calls plus 36 native downstream calls**, **307 complete native/Core VM buffer comparisons**, and **319 original Rust requests**. It compares 16,524 source rows and 16,448 names. There are 276 primary fixtures, 22 private ABI controls, and six maps connecting native admission to native mappings, content and query. All 149 JSON refusal cases match Rust's diagnostic family and source position in this corpus. All seven declaration error texts are exercised.

The 34 calls without Core VM replay are explicitly marked large native/original comparisons: actual 8 MiB input and one-byte overflow, actual one-million embedded lines and one-line overflow, 16,384/16,385 declaration arrays, long text, an ignored Google list and deep ignored data. No VM result is claimed for these calls.

The cases archive preserves every native input, output, workspace, invocation request and stdout/stderr receipt. The original-rust JSONL archive preserves every complete original request and response. The qualification report, independent artifact recheck and publication manifest bind the packaged evidence.

## Correction from revision v3

The previous revision misclassified trailing commas in typed arrays and incomplete
struct sequences. The correction changes only `typed_array` and `parse_sequence`:
they now return the original trailing-comma family in those positions. Empty
sequences and the existing incomplete-sequence checks retain their prior order;
ignored extension arrays keep their distinct original behavior.

All 269 previous fixture dictionaries remain equivalent as data, in their
original order. Seven cases were added: five typed arrays, a short struct
sequence and an ignored-array control. Every old and new case was rerun against
the unchanged original Rust implementation, with complete official VM comparisons
for the original VM-enabled subset and all seven new cases. The qualifier differs
only in the generated/native directory version. Local and remote authoring/builds
produced identical new HIA source and machine images. `SOURCE_REVIEW.json` and
the preserved original test inputs document the exact source relation;
`evidence/qualification.json` records the completed new gate.

The previous v3 package remains available at [commit 45df9cc](https://github.com/TrillionniumFoundation/hepta-runtime/tree/45df9cc15266300c2310e98755a31cd46d02b135/hia/authoring/source_map_v1/admission).
Its earlier 142-case JSON refusal corpus did not cover the new counterexamples.
This current package replaces that active component with v4 and does not rewrite
or relabel its historical execution evidence.

## Semantic scope

The independent reference preserves source and assertions from hepta-runtime **8da8ca25a59c186c155d9456ae17bd3836e53dd5**. Only visible observation wrappers are appended. Actual RawMap deserialization, validate_request, decode_map, decode_leaf and LineIndex execute unchanged. The recipe retains the original 23 source-map/content tests and verifies the exact 110 resolved dependencies against the original Cargo.lock. No original function or assertion is edited.

Version is required u32. File, sourceRoot and mappings are nullable strings. Sources and sourcesContent are nullable arrays with nullable string elements. Names is a nullable string array. Both ignore-list fields are nullable usize arrays. Objects and the original derived struct's exact ten-field sequence encoding are supported.

Recognized duplicates are refused even when their first value is null; unknown members may repeat. Top-level names and known strings require paired surrogate escapes. Ignored strings and keys inside ignored objects only validate four hexadecimal digits, matching IgnoredAny. Ignored numbers check syntax without numeric conversion. Ignored containers use an iterative stack, including the original behavior beyond 128 levels; 5,000 levels are exercised.

Typed numbers follow the original explicitly enabled serde_json float_roundtrip feature. Negative zero, signed-integer underflow and finite floating-point type errors retain their categories. Numeric overflow uses a pure integer decimal comparison against the exact IEEE-754 rounding boundary 2^1024 - 2^970. The corpus includes the exact boundary and neighboring decimals. This classifier does not format floating-point prose.

JSON typing completes before declaration checks. The order is version, file/root byte limits, selected declaration counts, selected ignore indexes, each source name and corresponding content, names, and required mappings. A present primary ignoreList, including [], takes precedence; null/absence falls back to Google. Both recognized values are type-checked, while only the selected list receives declaration quota/index checks. Extra sourcesContent entries count toward the declaration quota but consume no indexed lines.

Names and sourceRoot remain separate; nothing resolves a URL, opens a source file or executes JavaScript. Null content and empty content differ. Content metrics use UTF-16 units and the original CRLF, CR, LF, U+2028 and U+2029 convention. Full line tables and coordinate queries belong to the content component.

**A non-null sections array returns stage 3 for indexed handoff. This does not validate that array or later fields.** Indexed admission is a separate required layer. Admitted mappings are decoded text only; the mappings component owns VLQ/coordinate validation. The original oracle explicitly records a failure occurring after declaration admission.

**Full serde diagnostic text rendering is not implemented.** The native output carries structured error families, field/item identifiers and cursor positions; the qualifier checks all tested JSON positions and family choices. Complete prose, including floating-point formatting, remains a caller-layer requirement.

## Private ABI

Every word is little-endian u64; NONE is 2^64 - 1. String offsets in successful responses are relative to the response start. Strings are UTF-8 byte slices with explicit lengths.

The request is 64 bytes followed by exact raw JSON:

| Word | Meaning |
| ---: | --- |
| 0 | ASCII SMADIN01 |
| 1 | ABI version 1 |
| 2 | JSON byte count |
| 3, 4 | Existing global source/name counts, each 0..16384 |
| 5 | Existing indexed embedded lines, 0..1000000 |
| 6, 7 | Reserved zero |

Workspace is **1327744 + 2 * JSON_bytes**. The 8 MiB positive boundary actually used 18,104,991 workspace bytes, including a 31-byte untouched tail. The separate component observer permits source buffers up to 16 MiB and mutable buffers up to 32 MiB, with read-only source, sealed RX image, inaccessible boundary pages, 256 MiB address-space and ten-second CPU limits. The one-MiB compiler guard is unchanged.

The successful 192-byte header is:

| Word | Meaning |
| ---: | --- |
| 0 | ASCII SMADOUT1 |
| 1 | Stage: 0 admitted, 1 JSON/type refusal, 2 declaration refusal, 3 indexed handoff |
| 2..5 | Error code, parser position, field id, item index; zero on success |
| 6, 7 | Source/name counts |
| 8, 9 | sourcesContent declaration count; newly indexed lines excluding prior budget |
| 10, 11 | Source table offset (192), name table offset |
| 12, 13 | String pool offset/bytes |
| 14, 15 | Mappings slice offset/bytes |
| 16, 17 | File offset or NONE, bytes |
| 18, 19 | sourceRoot offset or NONE, bytes |
| 20, 21 | Existing source/name counts |
| 22, 23 | Ignore origin (0 absent, 1 primary, 2 Google); selected count |

Each source row has eight words: name offset or NONE, name bytes, content offset or NONE, content bytes, content lines, content UTF-16 units, ignored flag, global source index. Each name row has three words: offset, bytes, global name index. Empty strings have real offsets; null has NONE. The pool can retain extra content strings without corresponding source rows.

Refusals publish only 192 bytes. Words 6..9 become internal expected/found-kind and input-cursor diagnostics, not declaration counts; words 10..23 are zero. Field ids follow version, file, sourceRoot, sources, names, mappings, sourcesContent, ignoreList, x_google_ignoreList, sections as 1..10. JSON positions represent a consumed-byte cursor that maps to the original line/column.

Codes 64..70 are version, 16 KiB text, 16,384 declarations, selected ignore index, one-million lines, required mappings and 8 MiB map errors. Exact strings are in the composition document.

Output smaller than 192 bytes returns 4294967294 unchanged. Invalid frames/UTF-8 return 4294967295 unchanged. Insufficient workspace or successful-result capacity returns 4294967248 and 32 bytes: HGRWS002, kind (1 workspace or 2 output), required bytes, zero. No declaration rows are released on refusal.

## Reproduction

Use the fixed Hepta commit and Runtime source files matching the pins. The common sibling oracle package has publication manifest SHA-256 8a0b362c54f188e815ed3e352cc5ae24899da5ebd86e7f1d6fa8188a8a2c08f0. Supply B3 explicitly. To rebuild, copy the package's authoring/observer/bridge files to a fresh directory, leaving generated-v4 and native-v4 absent there.

~~~sh
python3 -I -B author_admission.py --hepta "$HEPTA09" --output generated-v4
python3 -I -B build_admission.py --hepta "$HEPTA09" --compiler "$B3" \
  --source generated-v4/source_map_admission_v1.hepta --output native-v4
python3 -I -B build_admission_oracle.py --recipe "$BASE_ORACLE_RECIPE" \
  --runtime "$RUNTIME" --cargo "$CARGO" --output oracle-fresh
python3 -I -B qualify_admission.py --hepta "$HEPTA09" \
  --official-inputs evidence/official09-inputs.json \
  --oracle-build-manifest oracle-fresh/build/BUILD.json \
  --base-oracle-recipe "$BASE_ORACLE_RECIPE" \
  --mappings-root "$MAPPINGS" --content-root "$CONTENT" --query-root "$QUERY" \
  --output qualification-fresh
~~~

Use isolated Python with no bytecode writes and no optimization. The oracle builds offline and locked with Rust 1.95.0. Its fresh ELF is checked against the new manifest, rather than requiring an earlier path-sensitive debug ELF. No 39 MiB oracle ELF or Cargo target/cache directory is included.
