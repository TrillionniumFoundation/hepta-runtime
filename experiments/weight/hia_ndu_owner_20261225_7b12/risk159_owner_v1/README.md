# Actual 159-word candidate rejection with a fixed control profile

Both existing fitted residual heads were staged through the admitted native
word-patch kernel, checked by the admitted native NDU budget selector, rejected,
and inversely patched back to the exact parent. The final parent is
`analytic_terminal_only` plus 159 positive-zero residual words. It is not E6's
original complete policy. No production owner or installed runtime was changed.

## Frozen parameter and policy identities

Each tensor is 1,272 bytes: little-endian binary64, C-order shape (3,53), with
rows WAIT, READ, REPAIR. Columns 0..47 are H48; 48 is bias; 49 is canonical
accumulated fee; 50 is remaining ticks / 6; 51 is rho/A; 52 is A. Forward is
the frozen `q0 + delta @ phi`, with an explicit `q0.copy()` zero branch.

| Object | SHA-256 |
| --- | --- |
| Direct159 | da6c6fc5d9555f5d2198ecd46b06b717e06c2302f48c68ba0d6446835542477c |
| Adam159 | 1c011f446a58189be3f054507024ec35d372476fae67eb0913b22e559e1f108d |
| Zero159 parent | fbb4fa31c3fa0c14ccb3fe426e39dcad529b17e379309c0adbe27fcc93feba50 |
| Fixed control profile | fc02d068aa046214a84e618a3d8d6687f940493ea321ac1d6b63acdfbed89e6d |
| Original scientific protocol | d4614bd44dfef980d168f26dac99e2c5ce0b63cf0618ff9917ff99ce12e20cbe |

The profile binds the base model and original 196-word q0/Belief readout,
analytic learned-law posterior, fee memory, common eta, lambda/gamma/cost,
features, decoder code, mask and tie behavior. Its digest is persisted in the
existing SQLite owner identity's namespace before initialization. Every
operation checks that namespace and the full frozen profile. Another database
with the same namespace still has another physical owner identity. Profile
transitions are unsupported. Thus a successful inverse patch restores the
combined residual-and-profile identity, without claiming to revert the profile
to the original E6 decoder.

The immutable base encoder and Belief are outside this 159-word object. The
owner transaction performs no forward pass; the actual scientific evaluation
has already used the source decoder and frozen parameters.

## Quality evidence and the actual rejection

The exact complete finite-development evaluation contains all 177 worlds and
80,425 fee-augmented states. `EVALUATION_RESULT.json` is 259,586 bytes with
SHA-256 `98cd7302c3d3fdde0984fedea768782534186310da6de787d89f884a7d141a11`.
Its independent verification is bound by SHA-256
`33348171e5ce432c99eeab83e8be6be7636c660f09f335b927f76e024d88fd5f`.
That separate audit verifies 2,478 saved PMFs, 562,975 legal action words,
15,134 outward scalar bounds, and 159 positive Bareiss leading minors.
This owner package reads and hashes the complete 177 saved evaluation records;
it does not rerun their DP or model evaluation.

The unchanged native selector receives outward Q32 enclosures of the original
absolute mean, pooled loss-CVaR95, and expected-call intervals. Gamma is 1/4,
call price is the research assumption 1/100, edit price is zero, all three
nonregression thresholds are zero, and the conservative score must be positive.
The original scientific comparator remains E6. An additional explicit owner
guard requires the same conditions relative to the actual
`analytic_terminal_only` transaction parent. This stronger engineering guard
does not change the scientific comparison or rescue either failed candidate.

For both candidates, both laws, and both comparators, native rejection bits
are 30: mean, risk, calls, and conservative score all fail. No candidate is
eligible. The independent-law evaluation never changes the policy-facing
learned posterior. The intervals describe numerical enclosure on the complete
old finite dataset, not population confidence or fresh-world confirmation.
The production compute price remains unknown and the COVERED flag remains unset.

## Actual execution and refusal qualification

| Check | Observed result |
| --- | --- |
| Official worker calls | 35 |
| Admission native calls | 24, covering actual forward/inverse patches and all eight quality cases for baseline and candidate code |
| Owner native calls | 12: two stages, eight quality checks, two inverse rollbacks |
| Total actual native calls | 36 |
| Actual word assignments | 1,908 including admission; 636 inside owner transactions |
| Completed stages | Both actual fitted heads |
| Final generation / epoch | 4 / 4, ready, no reservation or pending stage |
| Metadata/refusal cases | 26, before native invocation and artifact-backend read |
| Cold completed replays | Four, zero additional native/backend/evaluator calls |
| Remaining owner operations / leases | Zero unfinished operations; both leases formally released |

The counterexamples include profile substitution, an attempted profile switch,
owner/evidence/policy/lease mismatch, stale generation, Agent-supplied acceptance,
an E6-as-parent mislabel, incorrect tensor identity, and a second physical
database with the same profile namespace. Cold replay still reads the durable
SQLite journal and checks its integrity; it does not imply zero IO.

Measured execution used 1.66633766 self CPU seconds, 39.079309 child CPU
seconds, and 41.348699049 wall seconds. There were zero new Actor calls,
residual-head forwards, teacher DPs, worlds, weight fits, or gradient steps.
Existing candidate parameter writes are counted separately above. There were
zero model-quality promotions and zero production parameter commits.

An initial metadata-freeze attempt compared canonical JSON with the original
newline-terminated protocol hash. It failed before parameter reads or native
calls. The corrected check preserves the original file-format SHA; its failure
receipt is retained and unrecorded CPU cost is unknown. The actual native owner
qualification completed on its first execution.

## Reuse and scope

`FixedRisk159Owner` reuses the frozen R2 `SnapshotOwner` transaction logic.
`Risk159QualityGate` reuses its unchanged admitted HIA `_native` observation
checker, with a new strict 159-word profile/evidence schema. The original
196-word Q147 gate is unchanged. The compiler snapshot is the existing Hepta
commit `62649f3b05e84ef1309837de52958ca6df8fb923`; all compiler files and reused
owner sources are checked before and after execution.

The publication allowlist contains new source, profile/identity metadata,
aggregate numerical evidence, and sanitized receipts. It excludes actual
159-word tensors, withdrawn base weights, individual world/PMF bodies, SQLite
journals, compiler copies, and native artifact stores. This closes the isolated
fixed-profile rejection/rollback engineering path. It does not turn a nearly
optimal surrogate fit into a successful policy, deploy a new MCP service, or
establish a general stochastic NDU optimum.
