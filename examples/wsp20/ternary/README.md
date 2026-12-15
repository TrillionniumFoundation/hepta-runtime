# Frozen finite HIA controller programming

This directory implements the previously committed [ternary study lock](LOCK.md).
It is an **offline research subsystem**, with native candidate evaluation, native
selection, native policy execution, and native reversible editing of a private
64-byte controller image. It does not activate a production model or place orders.

The experimental code and [detailed protocol](PROTOCOL.json) were completed using
synthetic fixtures. This implementation has not evaluated October market outcomes.
The real 8/4/8 comparison remains blocked until the pinned historical input files
are recovered. Synthetic qualification proves the checks described below; it
provides no evidence of market profit or improvement to Hepta Neuron's live weights.

## Exactly what is optimized

The state is `code + 4 * (post[:, 0] > 0.5)`: first-side, Reset and binary-belief
bits yield eight states. The strict comparison is unchanged at the belief boundary;
exactly 0.5 maps to zero. Every state receives WAIT, Call, or Put, so there are
`3**8 = 6561` expanded controller assignments. The first state is the least
significant base-three digit. Missing input forces WAIT. The first two nonzero
proposals in each four-slot hour consume that hour's rights. Settlement outcomes
cannot change later actions. Rights reset hourly; continuation value resets daily.

Native HIA enumerates all 6561 assignments once, then selects 32 fixed variants:

| Dimension | Fixed choices |
| --- | --- |
| State/channel restriction | Full, no first-side, no Reset, no Belief, constant, Call only, Put only, actual use of both sides |
| Objective | Daily NDU, sum of hourly NDU |
| Fit gate | Full-fit aggregate, aggregate plus every single-date deletion |

No first-side, no Reset and no Belief require equal digits for states differing
only in that bit. Both-sides requires actual fit executions of both sides, not
unused coefficients. All twelve scenarios use lag-major ordering: 1, 250 and
1000 ms, each with fees of 0, 0.1, 0.25 and 0.5 bp.

A feasible policy has zero settlement gaps, positive aggregate cash, and positive
aggregate objective in every scenario. The deletion variant must additionally
pass after each single-date omission. Ranking uses the largest worst full-fit
objective, largest worst full-fit cash, fewer actual trades, fewer active expanded
coefficients, then the smaller expanded identifier. An infeasible search retains
WAIT. The independently recomputed raw F64 winner must pass the same strict signs;
otherwise the result is WAIT, with no alternative candidate search.

**Finite optimality is only relative to these eight-state ternary policies, this
integer execution grid, these fit data and the frozen gate/ranking.** It does not
establish optimality over arbitrary neural networks, continuous weights, alternative
state encodings, or even exact real-valued NDU ranking. The ridge and gradient
heads belong to a different policy family. Their fair training-method comparison
continues to use the same X, y, regularization and convergence criterion in the
separately locked October `match.py`; it cannot be replaced by this enumeration.

## Arithmetic and the independent oracle

For each side, the original F64 net payment is computed in the same subtraction
order as the frozen settlement routine. Its exact binary64 rational value is
multiplied by `10**9` and rounded to nearest, ties to even. The implementation uses
`float.as_integer_ratio()` and integer quotient/remainder, avoiding a second
floating-point rounding from `round(x * 10**9)`.

The HIA evaluator performs signed integer recurrence:

```
value = clip(reward + trunc_toward_zero(15 * value / 16), -4e9, +4e9)
```

WAIT has zero payment and still discounts continuation. Missing traded settlement
adds one gap, contributes no known cash, and sets lower/hour continuation to -4 bp
and upper continuation to +4 bp. Later actions remain frozen. Both settlement
marks must be missing together; asymmetric NaNs, infinities, negative costs and
payments outside the qualified integer domain are rejected.

Each cash rounding error is at most `0.5e-9` bp, each discount truncation error is
less than `1e-9` bp, and clipping is 1-Lipschitz. For a day with D slots, comparison
to exact arithmetic on the same raw binary64 rewards gives

```
|V_exact - V_integer / 1e9|
    <= 1.5e-9 * sum((15/16)**k for k in range(D))
    < 24e-9 bp.
```

Shared missing-settlement resets restart this bound. The sum of hourly objectives
has at most 24e-9 bp error per hour. Actual F64 arithmetic has its additional
ordinary floating-point roundoff; tests allow a small diagnostic tolerance when
checking the bound. **No tolerance or error bound weakens strict F64 acceptance.**
Every proposed policy is recomputed independently and compared exactly against
the original `checked.settle` routine. Reports retain integer and F64 daily arrays,
per-state belief-boundary diagnostics, near-zero scenarios and deletion diagnostics.

## Native versus host responsibilities

| Operation | Execution |
| --- | --- |
| Full policy enumeration, rights, settlement, NDU | Direct HIA machine code: `w20_ternary_eval` |
| Restriction gates, deletion tests, complete ranking | Direct HIA machine code: `w20_ternary_select` |
| Actions from edited signed image | Direct HIA machine code: `w20_ternary_path` |
| Compare-source-then-replace private controller image | Direct HIA machine code: `w20_ternary_swap` |
| Authoring, compilation orchestration | Python authoring builder and pinned Hepta compiler |
| Shared-library linking/loading | System `cc` linker and `ctypes` loader |
| NPZ validation, exact input quantization, F64 oracle | Python/NumPy |
| Provenance, frozen phase documents, file durability | Host filesystem |

The compiler is pinned to Hepta commit
`4eb5d1242f49745f5bceb2134e2db5f189952478`. Generated Core v8 source, object and
machine-text hashes are fixed in `build.py`. The generated source is reverified
and must exactly equal the authoring regeneration. The object is direct machine
code without an interpreter, Rust/C code generation or fallback. A system linker
then makes the shared object. This is not a claim that the authoring/compiler is
self-hosted, that backend refinement is proved, or that the whole language is sound.

Native functions validate complete numeric and shape domains before writing.
The host borrowed-buffer wrapper rejects aliasing, wrong dtypes, noncontiguous
arrays and read-only mutable ranges. It owns each buffer for a synchronous call.
It consumes the complete 64-bit packed return value, including ABI rejection codes
in the high 32 bits; truncating this return to u32 would lose an ABI error.
Maximum inputs are eight days, forty slots per day and 64 policies per evaluation
batch; each foreign buffer remains below 1 MiB. Numeric checks do not prove pointer
liveness or protect against a foreign caller violating the borrowed-buffer contract.

The preview starts with a zero image, verifies a candidate SHA-256, checks every
expected source word, exchanges all eight signed coefficients, checks readback,
and always inverts the exchange on success or exceptions. A stale source or late
invalid coefficient causes rejection before any mutation. This is a **private
in-process preview**. It is not a durable adoption journal, multi-process live-model
transaction, or crash-recoverable production rollout. Existing runtime weight-guard
journaling is a separate Rust facility and is not silently claimed here.

## Qualification and reproduction

The synthetic integer test compares all 6561 policies with an independently
structured vectorized oracle: 1,102,248 metric words, all 32 selection records,
and identical results for batch sizes 64 and 37. It checks signed truncation,
rights and state order, missing inputs and settlements, invalid late fields,
stale exchanges, borrowed-buffer aliasing, exception rollback, exact rounding
ties, the all-infeasible WAIT fallback, and 1176 raw F64 fields against the frozen
original settlement implementation.

The separate phase test manufactures clearly synthetic NPZ files. Fit succeeds
before validation files exist. Validation runs before held-out files exist. Reversed
synthetic validation returns veto the candidate; reporting still exposes its raw
held-out result and the WAIT result after veto. Changed code identities and attempts
to overwrite frozen documents are rejected. Shape-correct receipts with fabricated
candidate or veto fields are also rejected by full recomputation. No external
market-data file is opened.

From this directory, with the pinned compiler and the original R20 comparison:

```sh
make HEPTA_SOURCE=/path/to/Hepta \
  COMPARISON_SOURCE=/path/to/hepta-private-ci/qualification/wsp_r20_20261214/october qualify
```

The compiler checkout needs its `hepta`, `tools` and `docs` directories. Python
and NumPy plus a system C linker are needed. `build.py` rejects a changed compiler
checkout. The bundled `qualification.json` and `phase-qualification.json` are
synthetic qualification records, not historical fit or return reports.

## Frozen data phases

Only after recovering and authenticating the exact October source data:

```sh
python3 -B trial.py fit --data /path/to/october_npz \
  --comparison /path/to/hepta-private-ci/qualification/wsp_r20_20261214/october \
  --output /path/to/ternary_fit.json
```

This reads Y for October 5, 6, 7, 8, 9, 12, 13 and 14 only. Commit the fit artifact
before decoding October 15, 16, 19 and 20 for this study. Then:

```sh
python3 -B trial.py veto --data /path/to/october_npz \
  --comparison /path/to/hepta-private-ci/qualification/wsp_r20_20261214/october \
  --fit /path/to/ternary_fit.json --output /path/to/ternary_veto.json
```

The four-day block is a veto only: every proposal needs positive complete raw F64
cash and daily NDU in all scenarios, including hourly-objective proposals. There
is no fitting, ranking, runner-up search or threshold optimization at this stage.
After committing the veto document, report the final eight dates and all Y/W/X/Z/A
clocks once:

```sh
python3 -B trial.py report --data /path/to/october_npz \
  --comparison /path/to/hepta-private-ci/qualification/wsp_r20_20261214/october \
  --fit /path/to/ternary_fit.json --veto /path/to/ternary_veto.json \
  --output /path/to/ternary_report.json
```

Every document binds the protocol, all executable source, original comparison
dependencies, native binary, data hashes and prior phase artifacts. Documents are
created atomically, flushed, and never overwrite an earlier decision. The supplied
NPZ hashes provide provenance from this layer onwards; the caller must independently
authenticate the downloaded hourly source and decoder against the October manifest.

The download collector can call `trial.verify_fit_receipt(fit_file, data_folder,
comparison)` before allowing validation downloads. This repeats all 6561 fit
evaluations and the complete confirmation using only the first eight Y dates.
Before final downloads it can call `trial.verify_veto_receipt(veto_file, fit_file,
data_folder, comparison)`, which verifies the fit and the four-day veto and returns
the first twelve NPZ identities. Neither function opens later dates. A receipt is
accepted only if every field reproduces, except the observational elapsed-seconds
field. The collector must additionally bind the returned receipt and source hashes
to the already published Git artifacts; hashing an arbitrary file is insufficient.
The CLI uses these same checks before consuming earlier phase documents.

The complete report preserves raw and vetoed candidates, all twelve scenarios,
each day, deletion sensitivity, actual Call/Put counts, WAIT, integer/F64 differences
and state-boundary observations. It does not change strategy rules after evaluation.
