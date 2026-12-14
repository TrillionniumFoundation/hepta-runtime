# Official VM ledger supplement for five source-map components

This package replays the existing content, mappings, query, request and regular
admission gates through the unchanged official Hepta VM execution ledger. It
changes no HIA source or machine image and executes neither native code nor Rust.

| Retained gate | Historical complete comparisons | New original-budget candidates | Completed buffers and original ledger | Budget stops |
| --- | ---: | ---: | ---: | ---: |
| content | 287 | 287 | 287 | 0 |
| mappings | 646 | 646 | 646 | 0 |
| query, including 12 retained sort observations | 289 | 289 | 289 | 0 |
| request | 306 | 306 | 306 | 0 |
| admission v4, including 36 retained downstream observations | 307 | 307 | 307 | 0 |
| Total | 1835 | 1835 | 1835 | 0 |

The original five harnesses used private step budgets of 12M, 20M, 20M, 12M and
30M respectively and did not call the original ledger. Those records stay
unchanged. This supplement supplies the missing original-budget ledger evidence
for their already retained complete-buffer cases. Native-only large cases are
outside this VM corpus. These are repeated observations of the existing cases,
not 1835 additional native executions or new semantic fixtures.

## Source and evidence binding

Hepta remains fixed to `09b54a915d22d268cb8912600b91783923da9c87`.
The exact 57-file manifest is included. Each invocation uses 10,000,000 steps,
128 MiB owned heap and depth 128, with three distinct negative-ID external roots.
All captured official inputs are verified before execution, every loaded
official module is checked, and the complete inputs are checked after execution.

The recipe binds each original qualification document and native-case archive
to its published Git blob identity. It extracts only the selected regular input,
output, workspace and receipt files, checks all complete-buffer identities
against the original rows, and binds each row to its actual component image.
The original native receipts are preserved without rewriting. No reference
values are synthesized by a replacement source-map implementation.

Each successful invocation compares the full return value, input, output and
workspace, then calls the unchanged `_Machine.report`. All 1835 completed
observations have zero live owners and local loans, with matching allocations
and frees. The query and admission gates are partitioned by the actual original
component source; their imported calls are still attributed to their original
gates.

### Original mappings receipt format

The early fixed mappings observer records its raw 64-bit return as `core_u32`
after checking that the upper 32 bits are zero. Its image field is named
`image_sha256`; it has no `result_u64` or `artifact_sha256` field.
The strict replay recognizes this exact profile only when the original observer
SHA-256 is
`924913cb8cf1bd21eeeba431f14ec92cb330344444f1ac39a196097d223bf473`
and the original HIA source and image identities match. It checks the original
ABI status and every input/output/workspace digest. The later guarded receipts
retain their separate field checks.

This does not retroactively grant guard-page or read-only-memory guarantees to
that earlier observer. Its retained input-unchanged observation and original
scope remain unchanged. An initial preparation attempt expected the later
receipt schema and stopped before any VM execution. Its failure status and
script are preserved in the historical archive. The corrected recipe retains
the original observations and executes the complete strict corpus.

## Portable replay

From a checkout containing the five published component packages:

```sh
python3 -I -B replay_core.py \
  --hepta /path/to/Hepta-at-09b54a915d22d268cb8912600b91783923da9c87 \
  --packages /path/to/hepta-runtime/hia/authoring/source_map_v1 \
  --output /new/empty/strict-core-replay
```

The original sources, images, native gates and archives are read from those
packages. This supplement contains no duplicate native-case archives. A fresh
execution of this portable recipe completed all 1835 comparisons and matched
every original per-case ledger and observation. Its result records are retained
separately; replay counts are not added to the original counts.

The evidence archive retains all nine grouped result documents, every one of
the 1835 official VM ledgers, and the nine fresh replay result documents. The
archive manifest pins every member. Original native buffers remain in their
published packages. Host paths in initial observations document those runs;
the portable command uses explicit current paths.

Public route registration, production qualification, whole-runtime replacement
and old-stack removal remain false. No compiler is invoked or qualified here.
