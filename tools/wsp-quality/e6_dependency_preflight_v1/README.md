# E6 renewal dependency inspect and patch preflight v1

This component addresses an artifact-consistency gap: a joint-policy-v1 renewal
artifact stores raw parameters, physical parameters, generators and transition
tables, but the deployed NumPy policy executes the stored tables. Updating a
raw or physical field alone therefore does not update that executable policy.

The existing e6_core_gauge_bridge_v2 work already analyzes scale/gauge and the
raw/physical/generator/table relationship. This component does not rediscover or
rerun it. It adds a portable inspection and preflight boundary, tested on the
saved original E6 parent and B17 artifact.

## What the consumers read

The mapping is bound to seven exact source files in sources/ and SOURCE_PINS.
Categories overlap: fields unused in numeric inference may still be admission
inputs.

| Fields | Pinned NumPy role | Pinned native role |
| --- | --- | --- |
| family, n_grid | Branch and initial mass grid | Family/grid admission and execution |
| coordinates | Forecast thresholds and emission sign mask | Fixed normalized coordinates and execution |
| confusion | Observation update | Stochastic decoder validation and execution |
| network w1/b1/w2/b2 | Actual neural arithmetic | Shape/finiteness validation and arithmetic |
| core.tables: dt, drive, matrix | Actual transition lookup and products | Context, shape, stochasticity and execution |
| schema, public_dimensions, head_dimensions | Constructor admission | Schema/dimension admission |
| core.raw, core.physical | Not read by this inference path | Finite/shape metadata checks, without constitutive replay |
| core.generators | Not read by this inference path | Generator legality, without raw→Q→table consistency |
| nominal_raw, parameter_count, bank_semantics, target, core.kind, optimizer_constraint | Training/semantic/admission metadata | Several are admission constraints, not numeric inference inputs |
| fit | Artifact/training identity | Deserialized identity, not neural arithmetic |

A table can satisfy positivity and row-sum checks while failing to be the
exponential of the declared physical generator. Source identity and an external
JSON statement that a rebuild passed cannot establish that relationship.

The joint export stores normalized coordinates. Its coordinates field is not
the physical-boundary-scaled coordinates of a standalone cell. This profile
uses the pinned Policy factory's learn_boundary=True construction; the joint
schema does not carry a fixed-boundary flag or fixed_boundary_raw. Arbitrary
standalone-cell exports are unsupported.

## Supported preflight contract

The profile is E6 renewal: n_grid=31, 33 states, 43 public features, an 85→48→4
head, and twelve contexts with dt in {0.25, 0.5, 0.75, 1.5} and drive in
{-1, 0, 1}. Bounded duplicate-free JSON/gzip parsing validates finite values,
dimensions and unique contexts. Compressed bytes, decompressed bytes and
canonical decoded JSON with a trailing newline have separately named identities.

A changed artifact whose canonical execution projection is unchanged is
rejected as a functional candidate. A raw-only update cannot gain a functional
repair label from an external passed receipt. A head-only change may inherit
a completely value-identical core, while explicitly recording that the call
did not independently replay baseline physics.

A raw-led physics update must undergo live reconstruction and comparison of
all eight physical values, all three 33×33 generators and every element of all
twelve 33×33 transition tables. Only this actual computation supplies numerical
dependency evidence. The executed builder is the pinned existing IndependentLaw
and SciPy expm. Torch model/kernel source is read and hashed, never imported.
Neither Policy nor NumpyPolicy is instantiated.

A different execution projection is only a potential computational change; it
does not prove different actions, better reward or deployment readiness.
Every result keeps quality_proved=false and functional_repair_proved=false.

Table-only repairs, mixed head-and-physics changes, decoder edits, other grids,
context profiles or families fail closed in this version and need a separately
defined contract. There is no production write or registered MCP operation.

## Fixed numerical scope

Protocol, inputs and sources were saved to Library before reconstruction.
The fixed environment uses NumPy 2.3.5, SciPy 1.17.0, binary64 and BLAS thread
environment variables set to one.

| Material | Fixed maximum absolute discrepancy |
| --- | ---: |
| Physical values | 2e-14 |
| Generator elements | 2e-12 |
| Transition elements | 2e-11 |

These are predeclared engineering correspondence budgets, not certified
universal floating-point bounds, and were not adjusted after observing results.

The source envelope bounds boundary to [0.8,1.2], diffusion to [0.35,0.8],
absolute scheduled drift to at most 1.1, recovery rate to [0.25,2] and normalized
reset width to [0.06,0.12]. With 31 nodes, dx=boundary/16, active diagonal
magnitude is at most 256 and generator infinity row norm at most 512.
Physical/generator tolerances are explicit binary64 budgets at those scales.
The transition budget matches the existing independent law's 2e-11 row-sum
guard; native table admission uses 1e-9.

These thresholds do not recover Torch bit for bit or prove a universal numeric
theorem. Unsupported versions or larger discrepancies fail; a baseline failure
would be retained without threshold tuning.

## Four actual scenarios

The saved original parent gzip is 172,222 bytes, SHA-256
da7e77018f55126fe75cb83b1013ac117b444314228438a1e1abde866b620e3d.
B17 gzip is 162,017 bytes, SHA-256
cbf8412a0633853f97f4b7aa284e2afca9f38c79e8f8d6d0a6bd0b4711e6af54.

| Scenario | Observed outcome |
| --- | --- |
| Original parent numerical replay | Passed: physical error 0, Q error 1.8735013540549517e-16, transition error 2.4646951146678475e-14 |
| Actual B17 head edit | Entire core value-identical; inherited without new core replay in that call |
| Only core.raw[2] += 1/4, old derived fields retained | Execution projection identical; functional preflight rejected; external passed JSON ignored |
| Engineering core.raw[2] += 1/4 with full materialization | Complete physical/Q/table rebuild then another live consistency check passed; no quality claim |

Engineering materialization and checking use the same pinned independent
method. Their zero discrepancy says the candidate contains that method's
output; it is not an independent scientific oracle.

Actual counts: three law rebuilds, nine generator calls and 36 matrix
exponentials. Complete qualification plus waited inspect-CLI CPU was
1.59914 seconds; wall time was 1.671266083 seconds. Torch imports, Actor calls,
world evaluations and explicit RNG/entropy requests were zero. Original input
file bytes were unchanged. No old gauge study or native suite was replayed.

## CLI

~~~sh
python3 e6_dependency.py inspect --artifact /absolute/parent.json.gz --sources /absolute/pinned-sources
python3 e6_dependency.py inspect --artifact /absolute/parent.json.gz --sources /absolute/pinned-sources --replay
python3 e6_dependency.py patch-preflight --parent /absolute/parent.json.gz --candidate /absolute/candidate.json.gz --sources /absolute/pinned-sources
~~~

Optional --external-evidence FILE records a finite JSON statement's identity.
It is never authoritative. Only live reconstruction can supply the numerical
result for a physics update.

Exit 0 means supported inspection or a preflight ready for isolated evaluation,
never model-quality approval. Exit 3 rejects a preflight or numerical mismatch.

The private bundle contains original inputs, frozen source/protocol, both
engineering artifacts, every case report and complete cost logs. Reproduce
only in a fresh output parent:

~~~sh
mkdir -m 700 /absolute/new-dependency-run
python3 run_with_cost.py --source /absolute/extracted/e6_dependency_preflight_v1 --output /absolute/new-dependency-run/qualification_v1
~~~

## Remaining boundaries

The guard is not yet connected to the coordinator's write lifecycle or a
registered runtime service. It is a separate inspect/preflight API. It does
not evaluate complete Actor trajectories, model utility, independent truth,
calibration or population performance. Baseline inheritance, numerical
consistency, byte integrity and quality approval remain separate.

Inner body timings are subsets of the complete-process ledger. Input
acquisition, source preparation, agent/service work, archive/transfer work
and the outer meter are excluded, not assumed to cost zero.

## Independent review and saved-array boundary

The independent read-only review in independent_review/ checked the pinned
sources and all four saved case results without importing NumPy/SciPy or
rerunning exponentials, Actor calls or worlds. It found no material defect
within this narrow contract.

The baseline's temporary independently reconstructed arrays were not written
as separate files. Its saved discrepancies are source-bound observed reports,
not an independent offline recomputation of those exponentials. The original
exported arrays, source, versions, protocol and execution logs are retained.
Replaying them would be a new execution and must receive a separate ledger.

Public source does not republish private model arrays or the private-repository
source bundle. Obtain the seven exact source files and original inputs through
the authorized private evidence archive. Their required byte identities are
in SOURCE_PINS.json and SOURCE_FREEZE.public.json.
