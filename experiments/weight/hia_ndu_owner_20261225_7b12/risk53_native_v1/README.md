# Bounded native risk transforms and complete first-world observation

This package connects the existing fixed-eta risk-control algebra to an
admitted HIA native codelease and a physically identified, isolated WSP
parameter owner. It implements scale, terminal shift, continuation-unit
conversion, and a conservative action certificate. It does not train a
model or authorize a quality promotion.

The final profile is `7af38f50f691f1eb079e03b1341b3eee21e973746d451e6ac356c05936c7c568`.
The generated HIA source is 58,486 bytes with SHA-256
`e110f3e4d83e19ea22629c15517ca43ab513fafcd2294f6396407494cf6dfd92`.
`PROFILE.json`, `risk_contract.py`, and `ARITHMETIC_PROOF.md` define its
semantics and arithmetic limits. Qualification invokes the generated x64
ELF; the owner observation invokes the actual retained HIA codelease.

## Values and action semantics

The profile fixes gamma = 1/4, alpha = 19/20, lambda = 5, decision cost
c = 1/100, and horizon six. Its domains are f in [0,2], eta in [-1,3],
posterior p in [0,1], and absolute expected next value in [-24,1]. No input
is clipped. Fees are the exact sum of canonical binary64 edge-fee words;
they are not the repeatedly reconstructed state's `charges` value.

For x = f-eta:

- A = 1 + (5/2) clamp(x+1,0,2), in [1,6].
- rho = (5/2) max(1-|x|,0), and kappa = rho/A, in [0,5/7].
- U0_base = -f-5 max(f-eta,0).
- Normalized terminal scores are STOP = 0, PUT = -(2p-1)-kappa,
  CALL = +(2p-1)-kappa.

`expected_next_absolute` accepts E[V_next], where V includes the cost of
that next decision and every later decision, including the terminal one.
Present STOP is U0_base-c and continuation is -c+E[V_next]. Their normalized
difference is (E[V_next]-U0_base)/A; the present cost cancels. The global
-gamma*eta constant belongs once in the pooled objective. The owner adapter
refuses the alternative Vtilde=V+c convention.

`student_normalized` copies the three normalized continuation intervals
unchanged. It does not subtract another c or divide by A again. The action
order is STOP, WAIT, READ, REPAIR, SUBMIT_0/PUT, SUBMIT_1/CALL. Original masks
and first-index, strict-greater ties are retained. If independent score boxes
cannot prove that first-index maximum, the native action is `UINT64_MAX`
(unresolved), without an epsilon or midpoint decision.

## Actual evidence and results

The already frozen first development world, `development_000`, was selected
before this observation. All 396 fee-augmented rows are included, corresponding
to 368 physical states. Complete legal support includes learned-zero-probability
edges. No successful subset was selected.

The snapshot SHA-256 is
`e66b1efad41d5f17da2ab50f5e50fab2b7c58c15f1c4f9b386088aad24485809`;
its original scientific protocol is
`d4614bd44dfef980d168f26dac99e2c5ce0b63cf0618ff9917ff99ce12e20cbe`.
The shared eta is 84307385024375687/72057594037927936, frozen from the old
177-world E6 learned pooled-loss VaR95. It is not recomputed per state,
candidate, or independent evaluation law.

| Actual qualification | Result |
| --- | --- |
| Final-profile matrix | 109 native calls; 1,631 valid rows; 57 atomic refusals; 211,176 exact-point enclosure checks |
| Official codelease admission | 3 complete cases for baseline and candidate; 6 actual native calls |
| Official direct lease qualification | 3 calls; modified and released leases refused before execution |
| Complete first-world teacher EV | 396 rows; 365 certified actions; 31 unresolved |
| Complete first-world cached parent q0 | 396 rows; 396 certified actions matching the original frozen F64 decoder |
| Owner/readout | All 196 original words unchanged; zero parameter stages or quality admissions |

The cached parent q0 observation uses existing E6 continuation outputs with
the frozen analytic-posterior and terminal-shift decoder. This is the
`analytic_terminal_only` policy, not unchanged E6 or a newly fitted head.
Preparation performs 396 decoder-only calls from saved H49/q0 data, zero
Actor calls, and zero new teacher DPs.

The fee audit finds 27 physical states with multiple accumulated fees,
with at most three fees for one state. In 231 augmented rows the canonical
fee differs from reconstructed charges. There are 24 nonzero edge-fee/charge
residuals, with maximum 2^-56. The adapter preserves these fee-state identities.

## Why 31 teacher actions remain unresolved

The exact source audit finds 20 best-action ties: 18 WAIT/READ ties and two
WAIT/REPAIR ties. The other 11 have positive exact margins, with minimum
2^-57, while Q32 spacing is 2^-32. Such small margins cannot generally
survive conversion to independent boxes. Matching endpoints do not prove
equality or correlation of original exact values.

All 31 therefore remain unresolved. Higher precision or an independently
verified equality relation needs a separately qualified input contract.
An arbitrary tie choice would change the certificate's meaning.
`qualify_precision_limits.py` reproduces the audit from private frozen
evidence and retained native-input hash, with zero new native calls or DPs.

## Ownership and refusals

`Risk53Observer` binds the full evidence bundle, profile, model source,
196-word readout, evaluator, learned law, objective, dataset, native lease,
and persistent physical SQLite owner. The request must match the ready
head. Another database with the same namespace is not the same owner.
Rows come from frozen evidence, not Agent-proposed results.

The observer validates retained native input/output buffers, compares output
with exact reference bytes, checks original rational or F64 source-score
enclosures, and rechecks the unchanged head. Nine identity, completeness,
and staleness counterexamples fail before native execution and artifact
read. The lease is released; both isolated journals have zero unfinished
operations. Each observation has `authority: DENY_ALL`, not quality approval.

Zeroing a future 159-word residual restores q0 only. If analytic posterior
and terminal shift remain enabled, it restores the explicitly bound
`analytic_terminal_only` parent, not E6's whole policy. A policy transition
must also bind the control profile. No transition is performed here.

## Wire and numerical limits

All fields are little endian. Q32 endpoints are signed i64 integers. An
original scalar is enclosed by floor(value*2^32) and ceil(value*2^32).
Student endpoints may span full i64 because that mode copies and compares.

| Region | Layout |
| --- | --- |
| Input header | 320 bytes; HRSK53I1, version, count/size, fraction bits, mode, eta pair, horizon, reserved words, seven digests |
| Input row | 144 bytes; sequence, tick, mask, reserved word, fee/p/three-continuation pairs, state-fee digest |
| Output header | 320 bytes; HRSK53O1 and output row size, otherwise the bound header |
| Output row | 256 bytes; sequence, tick, mask, action, 12 interval pairs, state-fee digest |
| Batch | 1 to 512 rows; exact buffer extents |

Digests bind profile, objective, owner, learned law, dataset, model, and
evaluator. A structural mask check is not proof of source-state legality;
the evidence adapter supplies the linkage. All rows, including duplicate
state-fee digests, are checked before any output store. Rejected calls retain
the sentinel. Owned nonoverlapping buffers, protected input, and output
canaries qualify the actual ABI.

The proof avoids an overflowing num*2^32 product. For exact Q32 inputs the
conservative continuation-width bound is 26 units; the matrix reaches 25.
When each original scalar has at most one-unit enclosure width, the bound
is 158. These are numerical, not statistical bounds.

## Reproduction, cost, and limitations

Use the exact existing Hepta compiler commit
`62649f3b05e84ef1309837de52958ca6df8fb923`, verified against its full source
manifest. Worker, backend, and catalog identities are in the lease receipt.

```sh
python -B qualify_risk_native.py --compiler COMPILER_SNAPSHOT \
  --compiler-identity COMPILER_IDENTITY_JSON --output FRESH_RESULTS --build FRESH_TEMP
```

Lease/owner harnesses also need frozen R2 owner sources and authorized
private inputs. Publication includes source and sanitized aggregate receipts,
not weights, H49/q0 arrays, per-state evidence, SQLite files, native stores,
or the compiler copy.

The cost ledger retains the earlier one-call smoke, earlier 109-call matrix,
and stale-R1 preflight rejection before zero native calls. An initial
precision-audit guard failure compared an illegal placeholder after
normalization. Its corrected guard compares legal actions, retaining every
row and the same score rule. That failure's CPU cost was not recorded.

All retained risk-transform runs total 230 actual native calls, zero new
Actor calls, zero teacher DPs, zero model updates, zero gradients, and zero
new worlds. `publish/COSTS.json` separates recorded timing from unmeasured
setup/failure overhead. Qualification is limited to this profile and old
development data; it does not establish fresh-world gains, population
coverage, Pocket4 precision equivalence, full stochastic NDU optimality,
or production adoption.
