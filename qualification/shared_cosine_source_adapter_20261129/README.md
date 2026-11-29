# Native original-source adapter for the fixed shared-head research profile

This package moves **original checkpoint → actual head → prepared bundle** into
Rust. The previous transaction verified a caller-supplied source-model commitment;
this adapter additionally checks the complete bytes of the three recorded
`parent.pt` files and reads their original tensor storage. It is a pure library
function plus an isolated local CLI, with no production MCP registration.

## What is authenticated

`prepare(Request)` accepts bounded byte slices. Before reading tensor ranges, it
matches the complete checkpoint SHA against the fixed three-parent registry in
`src/profile.rs`. All three original checkpoints store the shared projection in
the ZIP_STORED member `epoch4/data/66`: 98,304 bytes at offset 2,493,568, shaped
256 × 96. The adapter transposes those bytes to the actual 96 × 256 shared W and
requires byte equality with `W0.npy` from the matching, completely hashed held
archive. It never interprets or executes the pickle metadata.

The complete held NPZ SHA authenticates each fixed compressed range. Raw deflate
decoding is capped to the declared decoded extent plus one byte; the decoded NPY
SHA and header are checked before extracting W, text, features, and labels. This
is a fixed-source adapter, not a general ZIP/NPY/PyTorch parser. New checkpoints
require a separately reviewed profile. The graph still uses cached features;
these checks do not re-execute the encoder or independently attest how its cache
was originally produced.

Candidate and selection files must match their explicitly supplied commitments.
The adapter does not validate the selection record's semantics, freshness, or
causal efficacy, and the receipt states `selection_semantics_authenticated=false`.
The proposed matrix remains a hypothesis for the separate task-quality gate.

## Exact represented radius

Every finite F32 is an integer multiple of 2^-149. If p and c are those integers,
the fixed relative radius 1/5 is checked as

```text
25 * sum((c - p)^2) <= sum(p^2).
```

`num-bigint` evaluates that comparison exactly over all 24,576 stored words. No
floating-point square, rounded radius, or tolerance can admit a boundary escape.
Nonfinite candidate values are refused. The native transaction's existing F64
check remains unchanged; this adapter provides stricter upstream admission.

## Observed qualification

`VALIDATION.json` records the source/protocol/result commitments and exact counts.
There were **19 native prepare calls and zero model forwards**:

- Ten admitted bundles matched independent Python reconstruction byte for byte:
  three fair-scaled BP candidates, one canonical secant factor, and all six sealed
  V3B LDA/Fisher candidates. Four also matched the previous transaction seal.
- All six V3B heads passed the exact final-F32 radius check, including the two LDA
  matrices whose compiler had contracted the rounded update inward once.
- The three original V2 `full_radius` matrices were refused before output creation.
- Five controls were refused before output creation: changing a checkpoint byte
  outside the head, swapping another parent's held archive, modifying the
  candidate, modifying selection bytes, and supplying a NaN candidate with its
  matching newly calculated hash.
- Reusing an existing output directory failed without altering its files.

The exact integer norm totals also matched an independent Python conversion using
`float.as_integer_ratio()`. These are source, representation, and preparation
checks. They supply no new quality evidence and do not change the candidates'
previous pass/fail outcomes. No model was promoted.

### Objective-matched V4 candidates

A subsequent fixed three-candidate protocol joined this adapter to the qualified
native transaction. It made three original-source preparations and nine complete
cached-head forwards. The compiled candidates passed the unchanged task gate for
seeds 137 and 557; seed 311 failed because protected NLL increased by 0.124030,
above the unchanged 0.10 cap. Maximum score difference from the sealed independent
reference was 2.30927e-14. All three restored exact bytes and original output bits,
then passed source-deleted cold recovery with zero new forwards. No candidate was
adopted, and the compiler's passing seeds were not combined with BP's passing
seeds to manufacture a 3/3 result. Candidate generation used analytic derivatives;
the native verification itself used none.

The first controller stopped after seed 137 had already completed successfully:
its Python comparison supplied the imported eligibility helper's two arguments in
reverse order. The native gate and inverse were correct. The continuation fixed
that wrapper call, authenticated the retained original input/phase/result bytes,
reused that completed transaction, and dispatched only seeds 311 and 557. The
original process-wall timing was not persisted and remains UNKNOWN; its three
completed forwards remain charged. `evidence/V4_CONTROLLER_FIX.patch` records the
source change and `VALIDATION.json` binds both original and continuation protocols.

## Use

Rust 1.95.0 release build with warnings denied passed. The dependency families
`sha2`, `flate2 = 1.1.10`, and `num-bigint = 0.5.1` already exist in the runtime.

```bash
cargo build --locked --release
target/release/hepta-shared-cosine-source-adapter \
  parent.pt held.npz candidate.f32 CANDIDATE_SHA \
  SELECTION.json SELECTION_SHA 0.5 NEW_OUTPUT_DIRECTORY
```

The CLI creates a private directory only after preparation succeeds, then stores
`bundle.bin` and `PREPARED.json`. Use the bundle's exact hash with the research
transaction in `../shared_cosine_metric_20261129`; a prepared bundle is not an
adoption certificate. The library itself opens no file and launches no process.

`qualify_adapter.py --help` documents the original archives, V2/V3B study folders,
gauge replay, and original transaction seal needed to reproduce the qualification.
Use a new scratch directory and a new evidence directory. The runner freezes all
cases and hashes before its first native call and has no automatic retry.

`qualify_compiled_v4.py` reproduces the V4 replay using the two recorded, exactly
hashed native executables. Its optional `--resume` is limited to the documented
single completed seed-137 controller interruption. A newly built executable needs
a new declared qualification protocol; it cannot inherit the recorded identity.

Production integration work is enumerated in `MCP_INTEGRATION_GAPS.md`. Connecting
to a remote host alone does not implement those missing code paths.
