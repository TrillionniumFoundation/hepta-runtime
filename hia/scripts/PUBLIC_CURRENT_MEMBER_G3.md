# Explicit current G3 public members

`CurrentPublicCompiler` can select an explicitly bound
`hepta.runtime.public-hia-service-compiler.v2` profile. Its constructor accepts
`g3_baseline` and `g3_generations` in addition to the existing four exact Git
commit/tree arguments, source paths and named Runtime profile. Both original
lineage directories are mandatory for v2; the original v1 selection accepts
neither. All adapters must be members of the complete Runtime source binding.

The underlying current service compiler performs the original complete cold,
16-stage/160-call G3 admission and actual source-selected producer operations.
The public adapter does not replace that admission with record summaries. The
original per-owner budgets, source capacities, SCC partitioning and HIA packer
controls remain in that compiler.

## Caller interface

- `bootstrap()` returns the actual current compiler descriptor for v2:
  `schema`, absolute `record`, and `pin` with exact `bytes` and `sha256`.
- `compile()` returns an explicit native-module v2 manifest. The manifest
  preserves its complete original source, image, classic entry zero, compiler
  custody and producer receipts. It has no `compiler_sha256` field.
- `admit_member(path)` rechecks the complete live compiler context, Runtime
  source binding, original producer directory, original compilation manifest,
  original build record, and both physical public source/image copies. It
  returns the verified manifest metadata without mapping or executing code.
- `open_module(path)` admits only a manifest registered by this actual build.
  Its derived loader performs a further custody check before the original
  sealed memfd and RX mapping operations.

The `compiler` and `compiler_sha256` legacy properties deliberately reject v2.
A caller must preserve the multi-owner descriptor rather than label the cold
B3 seed or custody-record hash as the whole compiler image.

## Exact capacity and loader relations

All seven original capacity profiles are unchanged. A public manifest changes
only the three buffer capacities and profile name from its complete original
history-profile compilation manifest. Reversing these four fields reproduces
the complete original manifest, including every producer record.

For v2, the public manifest and complete byte copies live in a separate
`public-members/<name>` directory. No file is added to the producer directory
after the current compiler has captured its entire membership and contents.

The retained native loader source stays unchanged. A separate derived program
has the explicitly bound compiler commit, v2 schema/hash fields, and a custody
callback immediately before native mapping. The recorded changes reverse to
the complete original loader bytes. Capacity checks, input/image hashes,
sealing, RX mappings, private buffers, source rechecks and invocation guards
remain from the original program. Python still provides this admission and
transport boundary.

## Qualification boundary

The first source gate runs 15 new controls and the original 6 profile and
26 public-entry controls: 47 tests, zero skips, expected failures or unexpected
successes. The new controls include physical receipt drift, source-manifest
mismatch, duplicate JSON, symlink/hardlink refusal, producer-domain mismatch,
entry and single-digest substitution, exact admitted bytes across a path
replacement, callback ordering before mapping, and
immutability of the complete original producer directory.

These are source and admission controls. No HIA target, public graph, helper,
authority profile, installation or production route is qualified by that gate.
The complete 64-component current service build and 166 direct-member graph
must still execute under their exact final source and compiler selections.
