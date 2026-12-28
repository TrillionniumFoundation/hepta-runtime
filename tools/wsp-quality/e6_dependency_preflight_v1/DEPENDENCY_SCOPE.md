# Dependency scope and conditional no-effect argument

This is a source-level dataflow argument for the fixed exported consumer,
not a new scale/gauge theorem, a machine-code proof or a model-quality claim.

## Conditions

- The pinned joint-policy-v1 renewal constructor and prediction source are used.
- The artifact is immutable during execution and is accepted by the supported
  schema/profile. Transition keys are unique.
- The same admissible public input and state are supplied to each policy.
- All requested transition contexts exist.
- The numerical environment applies the same operations to equal operands;
  hardware-wide or adversarial concurrency guarantees are outside this claim.

## Why raw-only changes cannot repair this exported execution

NumpyPolicy.__init__ reads schema/dimension gates, family, n_grid, coordinates,
confusion, network and the stored transition tables. For a non-GRU family it
builds a lookup map from (dt, drive) to the table matrix. It does not reconstruct
a generator or transition from raw/physical metadata.

If the canonical decoded execution projections are identical, the initial mass
built from n_grid and the public prior is identical. Induction over each elapsed
tick preserves equal mass: the same stored transition is multiplied, and the
same observation law, confusion matrix, sign mask and normalization are used.
The future forecast bank then uses the same scheduled transitions and threshold
mask. Finally the identical network operates on identical public, mass and bank
inputs.

Consequently, changing only raw, physical, generators or other unused metadata
cannot be the cause of a different output under these conditions. This is the
reason the preflight refuses a functional-repair classification even when an
external JSON statement claims success. No new Actor/world evaluations were
needed to establish this source dependency.

The converse is not asserted. A changed execution projection need not alter
actions or improve utility. It may affect unreachable states, cancel elsewhere,
or be only a numerically immaterial representation change.

## What numerical reconstruction adds

Policy.export is the producer-side connection from the differentiable raw
parameters to physical parameters, per-drive generators and expm tables.
The independent replay checks the entire stored candidate against one pinned
NumPy/SciPy realization of those dependencies at fixed numerical thresholds.
It supplies a live numerical observation; a hash or self-reported receipt alone
does not.

The direct independent law and the original differentiable implementation use
different numerical routes for reset-bin probabilities and matrix exponentials.
The comparison is therefore a bounded observed discrepancy for a frozen artifact,
not original Torch bit recovery or a general certified error bound.

Native Policy::validate supplies shape/finiteness/generator/stochastic-table
admission checks. Its current code does not establish raw→physical→generator→table
consistency. This new portable preflight does not silently change that native
validator or any running service.

## References within the pinned source bundle

- joint_deploy.py: NumpyPolicy.__init__, represent and predict.
- joint_model.py: Policy construction and export.
- joint_kernel.py: physical_from_raw, generator_from_physical and transition.
- joint_law.py: IndependentLaw physical mapping, generator and transition.
- joint_native_policy.rs: Policy::validate, representation and prediction.
- joint_task.py and legacy_task.py: the actual public-feature construction.

All source identities are in SOURCE_PINS and the execution freeze. Prior
e6_core_gauge_bridge_v2 research remains the reference for scale/gauge analysis;
that experiment was not rerun here.
