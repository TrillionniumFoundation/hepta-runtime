# Original Rust source-map oracle

This development-only JSONL executable exposes the unchanged original Rust source-map parser and content index. It is an observation oracle for the separate HIA replacements. It is not a replacement runtime or a default route.

## Rebuild

Use Python 3.11 or later, the Rust `1.95.0` toolchain, and an existing offline Cargo registry cache containing the pinned dependencies:

```sh
python3 -I -B build_oracle.py \
  --runtime /absolute/path/to/hepta-runtime \
  --cargo /absolute/path/to/.cargo/bin/cargo \
  --output /absolute/path/to/new-oracle-build
```

`--cargo-home` selects a different existing cache. `--toolchain` selects an explicit release; the recorded reference used `1.95.0`. The output directory must not exist. The recipe copies the original files into that directory, verifies their exact bytes, uses the published dependency lock with `--offline --locked`, builds the executable, runs all 23 original source-map/content tests, and freezes the result. It writes complete stdout/stderr logs, a dependency-subset receipt, and `BUILD.json`. A successful command prints the frozen executable path and its actual SHA-256.

The input checkout may contain later unrelated changes. Every source file listed in `source-pins.json` must still match Runtime commit `8da8ca25a59c186c155d9456ae17bd3836e53dd5`. Source drift is rejected rather than silently turning a different implementation into the reference. The published 110-package lock closure must match the original `Cargo.lock` in package name, version, source, and checksum. The original lock remains in the copied `original/` tree.

The parser, content index, worker, file admission, seccomp modules, fixtures, and tests remain complete. The only additions to original Rust files are the visibility bridges under `adapter/`. The tiny crate includes a runtime-configuration hook that always refuses; no parser call or original test uses it. It does not invoke a production runtime configuration. Original functions and assertions are never edited or replaced.

The reference debug ELF is identified by `reference/oracle-binary.json`; it is not included. Rebuilds in different directories can have different ELF hashes because Rust debug information records build paths. Use the actual rebuilt `BUILD.json` and its frozen binary together. Source identity and the unchanged original tests are asserted independently of ELF byte identity.

## JSONL operations

Each input line produces one output line. Errors use `{"ok":false,"error":"original error text"}`. The wrappers never follow a source-map URL or execute JavaScript. `map_text` and `request.text` are inert source-map JSON strings.

| Operation | Input fields | Successful result |
| --- | --- | --- |
| `vlq` | `digits`, optional zero-based `start` | `ok`, signed `value`, final `cursor` |
| `decode_leaf` | `map` object or `map_text`, optional `source_start`, `name_start`, `offset_line`, `offset_column`, `prior_mapping_count` | Declaration-order `rows`, stable `sorted_rows`, row/source/name totals, `leaf_maps` |
| `content` (alias `line_index`) | `text`, optional `used`, `positions` as `[line0, UTF16 column]` pairs | `line_count`, `utf16_units`, **`used_lines`**, `offsets`, optional single `offset` |
| `report` | `request` matching the original `WorkerRequest` | Full original `report` object |

A numeric mapping row contains six fields: `[generated_line0, generated_column, source_index_or_null, original_line0_or_null, original_column_or_null, name_index_or_null]`. `decode_leaf` calls the original private leaf function; full document/version/indexed-map admission belongs to `report`. Successful leaf requests return the complete row arrays; there is no row-suppression option in this frozen wrapper. Errors do not publish partial mapping rows.

Content success uses `used_lines`; on content errors the wrapper includes both `used` and `used_lines`. UTF-16 offsets can point between the surrogate units of an astral scalar. CRLF consumes two UTF-16 units and one line break. Empty text has one line.

A report request has the following shape. Query lines are one-based; mapping rows use zero-based lines.

```json
{"op":"report","request":{"text":"{\"version\":3,\"sources\":[],\"names\":[],\"mappings\":\"A\"}","expected_analysis_sha256":null,"collection":"mappings","offset":0,"limit":256,"generated_position":{"line":1,"column":0}}}
```

Nonzero pagination offsets require the original `analysis_sha256` continuation precondition. The original query selects the last generated position at or before the requested position, including preceding lines, and retains every coincident record up to the original 256-record limit. The bridge does not change this behavior.

## Captured evidence

`reference/test-original-source-map.stdout` is the complete original 23-test log, including the original frozen REA content-position fixture and budget tests. `reference/test-original-source-map.stderr` contains the associated compiler warnings. The original receipts and dependency-subset receipt retain the actual reference paths and command. `publication-manifest.json` hashes every published file and records the frozen reference ELF identity. It excludes target files, cache files, and executable binaries.

Passing these original tests establishes the reference oracle. It does not establish whole-runtime HIA replacement, production activation, legacy retirement, or semantic parity for HIA components that have not been independently compared.
