# Native HIA source-map position query

This component implements the original sorted-table query selector in HIA. It validates a complete numeric mapping table, finds the greatest recorded generated position at or before a requested position across lines, and returns every coincident mapping at that selected position in the supplied stable order. It refuses a selected group larger than 256 rows. It does not interpolate original columns.

The native code contains the row checks, binary searches, coincidence limit, status selection, and copying of selected records. Python authors HIA, constructs test inputs, observes execution, and compares results. The generated image does not call the Rust oracle or a host-side query implementation.

## Qualification

The complete gate passed on ai395, job `1a274309aa1-10ced-185b1`, with authoritative exit status 0 and complete durable output:

| Evidence | Observed result |
| --- | --- |
| Native query calls | 285 |
| Native upstream mappings/stable-sort calls | 12 |
| Complete native/Core VM output and workspace comparisons | 289 |
| Original Rust requests, with full captured request/response pairs | 266 |
| Selected mapping records compared with original Rust | 1,745 |
| Native stable-sort bytes passed directly to native query | 48 queries |
| Materialized large-table native/Rust cases | 8 |
| Private ABI controls | 31 |
| Original semantic error matches | 8; both original query errors covered |
| Query outcomes | All four original outcomes covered |

The eight large cases contain complete 199,999- and 200,000-row input tables, including a 200,000-record coincident group. Their complete native results are compared to the actual original Rust query; the Core VM is omitted for these eight cases. The 200,001-row private-frame refusal is also checked. Other fixtures cover empty input, one-based line zero, exact/before/after positions, empty intervening lines, maximum admitted coordinates, mapped/unmapped/named records, selected groups of 255/256/257 coincident rows, an oversized unselected group, and seeded sorted tables.

Each native call uses a read-only source mapping, an executable image sealed against writes, inaccessible pages at buffer boundaries, nonzero output/workspace sentinels, full output/workspace capture, and input/image identity checks. Both error paths leave no partial mapping payload. Private malformed frames, short buffers, output growth, and exact output capacity are exercised. Original Rust remains an offline test oracle only.

The query oracle appends visibility bridges to the complete original parser and parent module. It calls the original `validate_request`, `query_position`, and `mapping_row` functions. Every original function and test assertion remains unchanged; all 23 original source-map/content tests passed after adding the bridge. The exact 110 dependencies are checked against the original Cargo lock. The oracle uses synthetic source/name labels only to expose the numeric query selection; this does not claim original metadata rendering equivalence.

| Artifact | SHA-256 |
| --- | --- |
| HIA source, 22,534 bytes | `2ac79d0045390ce9d2b046f53d8c04682c50d136ca06021bec5196735a192254` |
| Native query image, 27,083 bytes | `4d390c43fea7df998db1060ce5e9998cf8d1a0e41ecf5f783bbf64ee26cf87c8` |
| Original Rust query oracle reference ELF | `c9c7301c26221b68d2a4889a0718d4d6c47bcea51fcefd736717cdbae3e3a00b` |
| Native upstream mappings image | `d4a71029516d08371c2833ede5c3b3208c7f4b3b6b94116b9948c0d662989604` |
| Development compiler image | `6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3` |

The HIA program has eight functions, 83 blocks, and 403 operations. It uses HIA program v9 for direct little-endian 64-bit reads. Authoring and the independent Core VM were run with Hepta checkout `09b54a915d22d268cb8912600b91783923da9c87`; exact loaded dependency hashes are recorded. Compilation used the pinned development compiler above. These are component qualification results, not a cold self-hosted compiler or production runtime admission.

## Reproduce

Use Python 3.11 or later, the pinned Hepta checkout, the pinned development compiler, the accompanying mappings component, the unchanged original Runtime sources at commit `8da8ca25a59c186c155d9456ae17bd3836e53dd5`, and the original oracle publication package whose manifest SHA is `8a0b362c54f188e815ed3e352cc5ae24899da5ebd86e7f1d6fa8188a8a2c08f0`.

Run from a fresh copy of this component directory, with absent output directories:

```sh
python3 -I -B author_query.py --hepta /path/to/Hepta --output generated-v1
python3 -I -B build_query.py --hepta /path/to/Hepta \
  --compiler /path/to/B3.image.bin \
  --source generated-v1/source_map_query_v1.hepta --output native-v1
python3 -I -B build_query_oracle.py --recipe /path/to/original-oracle-publication \
  --runtime /path/to/hepta-runtime --cargo /path/to/.cargo/bin/cargo --output oracle-v1
python3 -I -B qualify_query.py --hepta /path/to/Hepta \
  --oracle-build-manifest oracle-v1/build/BUILD.json \
  --base-oracle-recipe /path/to/original-oracle-publication \
  --mappings-root /path/to/native-mappings-component --output qualification-v1
```

The oracle recipe uses `--offline --locked`; `--cargo-home` selects an existing cache. It retains complete original source copies, unchanged original test files, complete test logs, and a freshly hashed frozen executable. Debug ELF hashes can differ across build paths. The qualifier verifies the actual manifest, all pinned original sources, exact appended wrappers, adapter files, lock membership, the complete original 23-test set, actual build/test logs, and the frozen executable before accepting a rebuilt oracle. The old frozen oracle is never overwritten.

`qualification-v1/RESULT.json` contains all observations and hashes. `original-rust.jsonl.gz` retains every original request and response without row truncation. A retained case archive contains complete input, output, workspace and native observation files for independent inspection; its manifest verifies every case against the result. The source and corpus generator reproduce the cases without depending on a historical executable path.

## Numeric interface

All words are unsigned little-endian 64-bit integers. `NONE` is `18446744073709551615`. Query lines are one-based; table rows and selected header lines are zero-based.

The 64-byte request header has these eight words:

| Word | Meaning |
| --- | --- |
| 0 | ASCII `SMQIN001` |
| 1 | Version 1 |
| 2 | Mapping count, at most 200,000 |
| 3 | Source count, at most 16,384 |
| 4 | Name count, at most 16,384 |
| 5 | Requested one-based generated line |
| 6 | Requested generated column |
| 7 | Reserved zero |

Exactly that many 48-byte rows follow. Each row contains generated line zero-based, generated column, source index or `NONE`, original line zero-based or `NONE`, original column or `NONE`, and name index or `NONE`. Input rows must already be sorted by generated line and column. Coincident records retain their supplied stable order. Unmapped rows must have all four original fields absent. Indices and coordinates must fit the original admitted numeric domain.

The successful 64-byte response header is `SMQOUT01`, error code zero, query status, selected line or `NONE`, selected column or `NONE`, first selected input index or `NONE`, selected mapping count, and interpolation flag zero. Every selected 48-byte record follows unchanged. Statuses are 0 `no_recorded_mapping`, 1 `mapped`, 2 `explicitly_unmapped`, and 3 `coincident_mappings`. The returned integer is the total produced extent.

Semantic error 1 is the original `source-map query line must be one-based`; error 2 is the original `source-map query has more than 256 coincident mappings`. Both return only a 64-byte error header with zero records. A malformed private frame returns `4294967295` with unchanged buffers. Output/workspace smaller than 64 bytes returns `4294967294` with unchanged buffers. Insufficient output for a successful selection returns `4294967248` and the 32-byte `HGRWS002` growth header specifying output kind 2 and the exact required size. The workspace needs 64 bytes.

## Remaining integration

The selector takes an already admitted, sorted numeric table. JSON and indexed-map admission, global source/name metadata, embedded-content lookup, original JSON rendering, pagination/continuation identity, worker isolation, route registration, and production admission remain separate work. For an empty query result, the original JSON omits `column_interpolated`; the future renderer must preserve that original shape. The numeric selector's zero flag does not publish JSON.

The qualification includes a real native mappings-to-native-query path for regular maps. It does not claim complete original `report` replacement, default-route activation, whole-runtime replacement, or permission to remove the legacy source-map implementation. Those flags remain false in the evidence.
