# Native F64 Belief edit with full causal-state validation

`weight_belief_semantic_roundtrip` is a narrow fixed-architecture research gate for
`joint-policy-v1`, renewal, 85 inputs, 48 hidden units and four learned outputs.
Only `network.w2[3]` and `network.b2[3]` may change: 49 binary64 coefficients.
The first three outputs, hidden body, decoder, transition tables and every other
checkpoint field remain bound to the original program. This profile is endpoint
classification at deadline 6, including early submission. It is not a
First-Passage/Reset or Call/Put model.

## Representation and exact edits

The input is a lossless safetensors network overlay. Its sole tensor is
`network.f64`, dtype F64, shape `[4324]`, flattened in this fixed order:
`w1[48,85]` row-major, `b1[48]`, `w2[4,48]` row-major, `b2[4]`.
Metadata contains schema `hepta.fit53.lossless-network-overlay.v1`,
`original_checkpoint_json` (the exact complete immutable original JSON) and its
`original_checkpoint_sha256`. This is a storage representation, with an explicit
parameter overlay, and introduces no neural layer or dtype conversion.

The gate authenticates the complete container while capturing its bytes. It
compares all 4324 parameter words to the parsed original checkpoint. It derives
the 49 allowed edit locations itself; callers cannot supply tensor maps, hidden
vectors, predictions, graph edges, posterior values or an assertion that the
candidate passed. The complete candidate JSON must differ only in those 49
coefficients, and the published artifact is read back against every candidate
network word. F64 displacement is checked by exact integers in units 2^-1074;
the sum of squared differences and the radius square are compared without
floating-point norms or tolerances.

`plan` performs the same numerical qualification without publication.
`roundtrip` uses the existing immutable artifact owner, evaluates the actual
candidate and always produces and validates its canonical inverse, including
passing candidates. Original files are never overwritten and no live model is
adopted. After publication, ordinary validation errors become refused quality
results and compensation still runs. A dropped caller cannot cancel the retained
owner or release the shared semantic-worker permit before compensation. A
process crash is not claimed to finish compensation: the original stays
unchanged and the existing artifact manifest retains the canonical inverse.
Recovery errors remain explicit and cannot yield an accepted result.

## Full domain and final value gate

Each supplied public schedule is parsed under the existing endpoint contract.
The gate generates every legal continuing action and every positive-probability
completion itself. State identity includes every field and exact accumulated
charge word. It does not collapse states to the teacher's Markov key, because
the neural input includes sunk charges. Limits are 128 schedules, 20000 states
per schedule and 131072 states total, with one shared non-queued numerical worker
and a 30-second cooperative numerical deadline. Incomplete coverage never
qualifies. Neither private packet files nor future observation labels are read.

The same original physical and neural predictor supplies baseline and candidate
features. Every state must retain its selected STOP or continuing action. A
changed action must be a swap between the two terminal classes and must have a
strictly positive certified utility difference. This sufficient condition is
deliberately narrow: it may refuse a genuinely beneficial changed continuation.
Such refusal does not prove that the candidate is globally harmful.

With unchanged selected continuation actions, identical future costs cancel in
the coupled difference recursion. Terminal gain has an outward lower bound; each
continuation lower bound is an outward sum of nonnegative represented native
branch weights times successor lower bounds. The branch rows are not silently
renormalized. The result is a certificate for this exact represented native
weighted DAG and the stated raw-table terminal law. It does not inherit a
Python graph certificate or establish a normalized physical Markov law.

Acceptance requires gross noninferiority at every generated state, and a strict
uniform mean root-gain lower bound after subtracting the caller's explicit edit
cost. The cost is not independently calibrated. Zero-gain worlds do not imply a
positive distribution-free net gain when cost is positive. A counterexample
refuses the candidate immediately; the receipt distinguishes the enumerated
world from unexamined remaining schedules. A passing supplied cohort is not a
claim about other schedules, holdout data, markets or production readiness.
The gate evaluates the final submitted candidate, not each hypothetical
intermediate step in a multi-edit plan.

## Numerical posterior certificate

The native worker checks nearest-even behavior and gradual underflow. The
stronger numerical admission requires every decoder entry in `[1/128,1]` and
outward row-sum enclosures inside `[1-2^-30,1+2^-30]`. Existing dimension,
nonnegativity, temporal and schema checks still apply. Under these conditions,
the existing X83 computation has absolute error strictly below `2^-41` relative
to exact arithmetic of the stored raw-table program, normalized only at
completed successful observations. This is a numerical error bound, with no
epistemic or market uncertainty claim, and no claim about learned-head error.

The independent Fraction program `scripts/check_b49_roundoff_certificate.py`
checks all 42 subsets of six ticks containing at most three observations.
It proves the following invariant for nonnegative exact coordinates `x_i` and
computed coordinates `xhat_i`: `a*x_i-e_i <= xhat_i <= b*x_i+e_i`, with
`E=sum(e_i)`. Let `u=2^-53`, `eta=2^-1074`, `gamma_k=k*u/(1-k*u)`,
`rho_plus=1+2^-30`, and let M bound exact mass and Z_min bound a normalization.

- A 33-dimensional matvec uses gamma_66: multiply a,b by `1-gamma_66` and
  `1+gamma_66`, and set `E'=(1+gamma_66)*rho_plus*E+2*33^2*(1+gamma_66)*eta`.
- A likelihood uses two products and one sum. Its relative bound is gamma_3,
  additive bound `d_l=3*(1+gamma_3)*eta`. Multiplication gives
  `E'=(1+u)*(b*M_max*d_l+((1+gamma_3)*C_max+d_l)*E)+33*eta`.
  The b on the right is the previous envelope, before the likelihood update.
- For normalization, with `d_s=33*(1+gamma_33)*eta`, use
  `D_lo=(1-gamma_33)*a-((1-gamma_33)*E+d_s)/Z_min` and
  `D_hi=(1+gamma_33)*b+((1+gamma_33)*E+d_s)/Z_min`.
  Then `a'=(1-u)*a/D_hi`, `b'=(1+u)*b/D_lo`, and
  `E'=(1+u)*E/(D_lo*Z_min)+33*eta`.
- The final positive event sum has 16 terms. Its error is at most
  `max(1-a*(1-gamma_16),b*(1+gamma_16)-1,0)*M_max`
  `+(1+gamma_16)*E+16*(1+gamma_16)*eta`.

Every recurrence operation is exact rational arithmetic, projected outward to
256 fractional bits to bound integer growth. The program also proves positive
normalizers and a generous intermediate magnitude bound below 2^16, establishing
the no-overflow premise without using observed model errors. The worst case is
observations at ticks 4,5,6; the exact upper fraction is less than 2^-41.
The guard constructs `[next_down(X83-2^-41),next_up(X83+2^-41)]` without falsely
clamping the raw-table law into a normalized probability. An unresolved or
negative terminal margin is refused, never replaced by zero and accepted.

## Source identity

`expected_implementation_sha256` hashes the literal byte prefix
`hepta.b49-guard-source.v1` followed by one zero byte. For each entry in the
ordered `SOURCES` array in `src/mcp/weight_b49.rs`, append little-endian u64
path-byte length, UTF-8 path bytes, little-endian u64 source-byte length and exact
source bytes, then take SHA256. This covers the gate, numerical program, reused
core, exact arithmetic, patch/inverse sources and dependency lock. It is a
compiled-source commitment, not authentication of a malicious executable;
the independently published CI artifact manifest supplies the commit/tree and
executable SHA binding. Source CI success and an isolated research call do not
mean any deployed service has been upgraded.
