# Native recursive NDU evidence for the WSP parameter owner

This package closes the complete-path scalar recursive-utility **HIA codelease
consumer** gap in the persistent WSP owner. It reuses the project's original
recurrence/evidence format, pinned HIA compiler, R2 parameter owner, existing
quality gate and original benchmark evaluator.

Recursive NDU already exists in the project. `hepta/hia_ndu.py` invokes an
identity-checked external Rust process. The existing `hia-ndu-value` wrapper is
a one-step value interface with its own bounds and rejects projection. These
are preserved. Neither supplies the complete-path borrowed-buffer codelease
entry needed here. The builder's `tools/hia-ndu-bridge/src/main.rs` source path
returned 404 at the pinned private-ci main. Exact source identities and limits
are recorded in `SOURCE_AUDIT.json`; no claim is made that recursion was absent.

## Components

`generate_recursive_hia.py` emits `ndu_recursive_scalar_q32.hia`. Its immutable
input includes all original context/event/preference digests, terminal, bounds,
the fixed profile and owner-binding digest. It returns every U[0..n], projection
count and copied identities. `ARITHMETIC_PROFILE.md` derives the split Q32
multiply and overflow-safe clipping conditions and states the domain limits.

`recursive_contract.py` provides strict packing, decoding, original Rust receipt
framing and an independent Python arbitrary-precision oracle. Native utility
calculation does not call Python. The owner checks every retained native output
byte and then hashes the upstream evidence stream. SHA-256 is integrity, not
external authority. Rust native parity was not run: no source-qualified Rust
binary or toolchain was available. Upstream goldens and the independent integer
oracle were used, explicitly recorded in the results.

`frozen_paths.py` reuses hash-verified `value_core.parse_law`,
`posterior_canonical` and `complete_pmf`. Before evaluation, the study fixed
dataset case zero (`development_000`), E6/target012 and both historical laws.
It enumerates all positive-mass terminal paths, retaining their source, full
Actor actions, probabilities and terminal support. Original net payoff PMF,
probability mass and action-call counts must match exactly. Terminal support
is a finite benchmark law atom, not an observed production outcome.

`recursive_owner_adapter.py` wraps the existing trusted quality callback. An
Agent supplies an exact request against a frozen binding, not an acceptance
boolean, new preferences or terminal evidence. Complete stage, persistent DB,
leases, profile, units, law/model, path coverage and gross-terminal/fee identities
are checked. The admitted native entry evaluates each full path and its unit
discount control. The existing risk-budget gate supplies the numerical decision
unchanged; recursive values are separately named advisory evidence.

## Results

| Qualification | Observed outcome |
|---|---|
| Native arithmetic | 1,115 valid paths, 4,296 events; all native bytes equal the independent oracle |
| Raw-wire rejection | 43 cases, all output bytes untouched, including duplicate event at horizon 512 |
| Original golden | NDU-GV-001 exact; signed, zero/unit discount, clip and i64 extrema pass |
| Real frozen paths | 2 weights × 2 laws × 2 terminal paths = 8 complete paths, 7 events each |
| Unit discount | Exact original net PMF recovered; mean conversion error 2.79e-10 within 6.98e-10 bound |
| Formal admission | 52 official HIA worker calls; three codelease adoptions |
| Owner operations | 58 native calls: 48 recursive/control, 6 existing budget, 4 actual Q147 patches |
| Transactions | Historical target accepted; real E6 inverse rejected; full target bytes restored |
| Identity and evidence refusals | 12 cases before any backend read or native call |
| Cold replay | Four completed operations; zero added native, artifact or quality calls |
| Final state | Two owners ready, no unfinished operations, three leases legitimately released |

The admission measurements additionally record 46 native calls: baseline and
candidate executions of 3 patch, 4 budget and 16 recursive/control cases.
These are separate from the 58 owner calls. Full external search cost and net
optimization benefit remain explicitly unproven in the official cost ledgers.

The first arithmetic attempt stopped after seven native calls because a test
fixture expected a projection when the rounded sum exactly equaled the bound.
The expected count was corrected from one to zero; the kernel did not change.
The failure remains in `publish/FIRST_ATTEMPT_FAILURE.json`.

The predetermined first world's reachable paths yield **zero recursive-value
difference under both laws** for E6 versus target012. This result is retained;
the world was not changed after seeing it. Existing acceptance rests solely on
the old finite 177-world budget evidence. No new scientific candidates, worlds,
model forwards or gradient steps occur here. Four patch invocations perform
588 real parameter-word assignments to isolated native buffers and local
snapshots of two previously existing weight vectors. No production model is
changed, and no new model-quality improvement is claimed.

## Execution and reuse

The explicit `--owner-source-root` must match `REUSED_R2_SOURCES.json` and contain
the existing `owner/` and `ndu_budget/` modules. No duplicate owner implementation
or compiler tree is included. The initial and R2 allowlists remain frozen.

```bash
python -B recursive_v1/qualify_recursive.py \
  --compiler QUALIFIED_HIA_SOURCE \
  --compiler-identity COMPILER_62649_OWNER_IDENTITY.json \
  --output NEW_NATIVE_EVIDENCE_DIRECTORY

python -B recursive_v1/prepare_frozen_paths.py \
  --archive AUTHORIZED_HISTORICAL_QP_ARCHIVE \
  --recovered AUTHORIZED_DEVELOPMENT_INPUTS \
  --output NEW_PRIVATE_PATH_DIRECTORY

python -B recursive_v1/qualify_recursive_owner.py \
  --compiler QUALIFIED_HIA_SOURCE \
  --compiler-identity COMPILER_62649_OWNER_IDENTITY.json \
  --owner-source-root DIRECTORY_WITH_R2_OWNER_AND_NDU_BUDGET \
  --math-root AUTHORIZED_MATH_INPUTS_ROOT \
  --archive AUTHORIZED_HISTORICAL_QP_ARCHIVE \
  --prepared-bundle NEW_PRIVATE_PATH_DIRECTORY \
  --output NEW_OWNER_EVIDENCE_DIRECTORY
```

Outputs are exclusive-create. Private checkpoints, raw statistics/worlds/actions,
full path bundles, worker inputs, SQLite logs, compiled binaries and the compiler
copy are excluded from publication. Synthetic arithmetic qualification needs no
model data; real-checkpoint qualification requires the authorized local inputs.

## Wire and scope

Input size is exactly `320+96*n`; output size is `288+8*(n+1)`. Transport integer
words are little-endian; upstream evidence framing is independently big-endian.
Input header: magic/version/n/row-size/Q-bits, terminal/lower/upper, zero reserved
words, five original context digests, profile digest and owner digest. Event row:
sequence, instant, discount, zero reserved word, event and preference digests.
Output header: magic/version/n/projection count/Q-bits, zeros, all seven digests;
then signed U values. `pack` and `reference` are the executable wire contract.

This entry does not implement forward preference solving, learned coefficients,
stochastic conditional expectation, Z/noise, subject-tree conservation, general
NDU optimization, production preference authentication or live compute prices.
It does not broaden the Q147 parameter domain into Belief or terminal/STOP
decoder coordinates, and does not resolve cloud bootstrap ownership. Those
tasks are not implied by an arithmetic golden or a successful local rollback.
