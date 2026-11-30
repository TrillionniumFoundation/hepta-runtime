# Native UniqueJson parsing and diagnostics

## Qualified behavior

The distinct HIA parser implements the original UniqueJson visitor in src/mcp/rea_evidence.rs. It accepts bounded UTF-8 JSON input, retains the ordinary owned Value node layout, rejects recursively duplicated decoded object keys, and treats $serde_json::private::RawValue as an ordinary key. The existing worker Value decoder remains a separate policy.

The actual full original crate produced 576 reference results: 217 accepted Values and 359 errors. The native gate exercised all 576 cases in 728 fixed chunk observations and 63 refusal controls. All 243 successful observed Value serializations and 1,455 complete error streams matched the original bytes. The original 1,440 wire observations also remained identical after the append-only reference observer was added.

The corpus includes decoded-equivalent escaped keys, NUL/newline/non-BMP keys, nested duplicate precedence, invalid UTF-8 and every individual byte inside a JSON string, number boundaries, depth boundaries, sorted/reversed/random large object insertions, a 140,000-byte duplicate key, chunk boundaries, and exact 8 MiB input.

This qualifies the parser, actual numeric continuation, original Value finalizer, and complete native diagnostics. The public file route, general owned dispatcher, default registration, and whole runtime remain separate integration requirements.

## Actual source and images

| Product | HIA source bytes and SHA-256 | Actual image bytes and SHA-256 |
| --- | --- | --- |
| UniqueJson parser | 138562 / 69ea8d81a665fd5328d8014f5cd557fe60afadf46009aab9395ee160ce77370d | 187502 / 31e0a66f589e22dcfe77eed150f0fd4dadb1aa02b1127af0c47fe5a34c89e5e3 |
| Native diagnostic writer | 56290 / ab1a8ba3e85efd8f4b5e67d1a3924828e5a3dc886bba74b191f9c0e05657973a | 68482 / 1d2b3d7ff26c08aacca3765ecbf8a581daebd262e9dfb94e1c8d78a26a200cbe |

Both images were emitted twice by the unchanged pinned B3 compiler d3e2c90173cf733e42b299d0c4274df4b593a12f; the two images for each source were identical. All original compiler limits remain unchanged. Python source authors and observers are construction and qualification tools; parsing, diagnostics, numeric decisions, Value sorting, and serialization execute in native HIA.

## Parser interface

The six-argument borrowed-buffer entry receives a request, an output buffer of at least 128 bytes, and a private arena of at least 77824 bytes. The request uses HRAUDQ01 with the same 64-byte field structure as the existing stream decoder. Initial op 1 requires sequence 1 and an admitted external input budget in 1..8388608; empty documents use this nonzero budget followed by EOF. Feed op 2 accepts up to 65536 bytes. Op 3 supplies EOF, op 4 supplies an actual numeric normalization result, and op 5 resumes buffered input. The reply is HRAUDR01.

| Reply byte offset | Field |
| --- | --- |
| 8 | 0 needs input; 1 parsed; 2 error; 3 numeric pending; 4 resume; 5 capacity required |
| 16 / 24 | Error code and parser failure position |
| 48 / 56 | Pending numeric span, or duplicate decoded key span for error 106 |
| 64 | Required arena capacity for a nonmutating capacity reply |
| 72 / 80 | Root node and used arena bytes |
| 96 / 112 / 120 | External bytes fed, sequence, version 1 |

Errors 1..23 retain the existing serde syntax/EOF meanings. Error 106 identifies a duplicated decoded key after its entire value has parsed. Error 107 is a private arena invariant failure. Capacity refusal returns 4294967294; invalid requests return 4294967295.

The parser retains 34 original functions exactly and changes five named functions. New helpers maintain a per-object AVL index. Object node +56 stores the index root. Member node +80 stores its height in the high byte and left node offset in the low 56 bits; +88 stores its right node. Original semantic/link/allocation fields retain their meaning. Scratch 4608..6656 is private to this decoder and does not overlap the JSON grammar stack. The existing Value finalizer orders object members through its original links and does not depend on these index fields.

The arena must originate from the caller's fresh initialization through this parser. Its shared HRAVDW01 layout provides compatibility with the qualified finalizer; the owning dispatcher must keep the parser policy and its private state together.

## Native diagnostic interface

The error writer receives the immutable full bounded input as its read buffer and the actual rejected arena as its work buffer. Its 64-byte request is placed at arena offsets 1024..1088. Only that request region and private continuation state at 1152..1280 may change.

| Request byte offset within arena | Field |
| --- | --- |
| 1024 / 1032 | HRAUEQ01 and version 1 |
| 1040 / 1048 | Op 1 initialize or 2 render; sequence |
| 1056 | Render budget, 1..65536 for op 2 |
| 1064 | Mode 0 serde detail, 1 parse_unique_json context, or 2 verify_evidence context |
| 1072 / 1080 | Exact original input byte length; reserved zero |

The HRAUER01 reply has a 64-byte header: status, sequence, category, line, column, returned chunk length, and total text length. Status 0 is initialized, 1 has another chunk, and 2 is complete. Category 1 is Syntax, 2 is Eof, and 3 is Data. Return size is 64 plus the chunk length. The caller continues until status 2; arbitrary decoded key bytes are not truncated.

The error offset from the parser denotes the point at which parsing detected the failure. For duplicate-key Data errors, original serde_json 1.0.151 calls end_map before fix_position: it consumes following whitespace and, when present, the closing brace. The native writer reproduces this step over the immutable full input before counting the byte-based line and column. Existing syntax/EOF positions already contain their original location.

Mode 1 adds the original parse_unique_json context. Mode 2 adds the original verify_evidence context. Rendering that context is component behavior; it does not by itself qualify the public file operation.

## Actual qualification and preserved evidence

Native execution: 13041 calls, 366 actual numeric acknowledgments, 61.9407207919 seconds under the original 120-second budget. File descriptors and tasks were unchanged; all descendants were reaped. The full 5504-file original source and 103 prerequisites retained their bytes, modes, and identities.

Independent complete frame reconstruction: 12.3066873339 seconds under the original 120-second budget. It reconstructed 13867420931 original five-segment bytes with SHA-256 2b43e650cd2d42c52e3e9b7e47bdb8f386424ace50cea729e4956f933cb35b95. All 1785 exported files were read in full and checked.

The reference used the unchanged original 360-registry-package graph, Rust 1.95.0, locked offline release settings, and two build jobs. Its actual compile took 518.201464178 seconds under the original 1800-second budget; UniqueJson observations took 0.465746419 seconds and the unchanged wire compatibility observations took 0.115164050 seconds, each under its original 120-second budget.

A stale output filename in the reference collection driver caused an outer failure after the actual compile and UniqueJson run succeeded. The complete failed attempt remains preserved. An independent completion checked the existing original results without replay, performed the remaining compatibility run, and verified all source, registry, and 653 compiled artifact files. A subsequent extraction-mode mismatch is also preserved; a fresh complete readback retained the archived modes and passed. No original assertions, fixture count, source pins, or time budgets were relaxed.

The complete independent reference closure contains 25,513 files in 30,724 entries and 22,021 distinct full objects, totaling 2,357,251,955 logical bytes. Its 822,505,465-byte archive has SHA-256 cecb4756256a79bc491d3537100fe298bd484ce924853bccf2e96396841ec083. Both the source-side collector and the independent Mac reader consumed every object in full; the source collector checked all original file bytes, modes, and physical identities again after capture.

Complete source and execution custody are stored with qualification/runtime-rea-public-envelope-20261128-2ac5/unique-json-v1. Source composition metadata remains a source-authoring receipt; actual execution qualifications are separate records.
