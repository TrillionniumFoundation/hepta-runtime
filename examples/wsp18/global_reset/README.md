# Global NDU across budget resets: exact HIA fixture

This synthetic fixture directly compiles a global, finite-horizon NDU controller
into native HIA machine code. Its exercise budget resets at declared episode
boundaries while its utility preference state continues across those boundaries.
It adds no candidate to the frozen real-checkpoint experiment and does not fit
a real cross-hour market law.

Three generated HIA functions were executed over every one of the 36,856 declared
preference pairs. All 27,678,856 intermediate node integers matched the exact
integer reference, and their final action scores matched separately generated
terminal-payment oracle digests. Independently, exact rational polygon refinement
proved equality of the rational networks and a terminal oracle throughout the
continuous triangle `-9 <= alpha <= beta <= 9`, using 902 regions in total.
The finite native-input test and the continuous mathematical proof have distinct
scopes.

## What is being optimized

For bounded instants `r_t` in `[-4,4]`, the objective is the expectation of the
single nested utility ending at the full horizon:

```
U_T = 0
U_t = clip(r_t + gamma * U_(t+1), -K, K)
K = 4; gamma = 15/16 per decision tick
```

An exercise consumes one right. At the next declared reset, the next episode's
budget replaces the remaining-rights counter. Reset never clears settled income
from the utility history. The sufficient utility prefix has the form
`F_t(x) = clip(a_t + b_t*x, L_t, H_t)` with `b_t > 0`. For action selection it
can be represented by the two thresholds
`alpha=(L_t-a_t)/b_t` and `beta=(H_t-a_t)/b_t`; restoring root-unit utility also
requires `a_t,b_t`. This compression preserves utility preference, not all
information required to predict a market.

The Bellman compiler consumes finite joint event laws, including payments and
the next observation together. If `J_t` denotes the best expected
`clip(U_t,alpha,beta)`, its transition is

```
lo = clip(-K, alpha, beta)
hi = clip( K, alpha, beta)
Q(action) = E[r + gamma * J_next((lo-r)/gamma, (hi-r)/gamma)]
J = max of the admissible action scores
```

The expectation precedes the current action choice; future choices can use
already observed payments. Finite affine operations, min/max and expectations
produce a continuous piecewise-affine function, represented exactly with
`max(x,y)=y+ReLU(x-y)`. The input artifact contains every node and every rational
coefficient, obtained without gradient optimization.

## A counterexample with legal bounded instants

The minimal example has two one-tick episodes, each receiving one right. The
first gross payment is `-2,0,4`, each with probability `1/3`, at zero cost. At
the second tick the independent `(gross,cost)` atom is `(3.99,0.01)` with
probability `2/25` or `(-0.30,0.01)` with probability `23/25`. Waiting pays zero;
Call/Put pay `+gross-cost` and `-gross-cost`. Every instant for either direction
is already in the supported interval.

The first optimal action is Call. After the budget resets, the globally optimal
action depends on the first settled instant:

| First instant | Integer thresholds `(15*alpha,15*beta)` | Next optimal action |
| --- | --- | --- |
| -2 | (-32,96) | Put |
| 0 | (-64,64) | Call |
| 4 | (-128,0) | Wait |

The exact global value is `1697/2400`. Independently optimizing each episode,
then evaluating that policy under the global objective, gives `14359/24000`.
The difference is `2611/24000`. These values are reproduced by the HIA root
and carried-preference heads, not inferred from a loss curve.

This is an NDU improvement. The global policy's expected cash is `33/50`, below
the episode-local policy's `5249/7500`; it is not a cash-profit improvement.
The mathematical reference and its additional independent examples are pinned at
[the theory commit](https://github.com/TrillionniumFoundation/hepta-private-ci/tree/cb8b2ed841ed3c6faa5533e6709a31ce6e36a5f7/qualification/wsp_semantic_20261214/theory).

The third graph embeds the example in eight ticks with budgets of two at ticks
0 and 4. Only ticks 3 and 4 can trade; the other six ticks must wait. For this
specific shape, `J8(alpha,beta)=gamma^3*J2(alpha/gamma^3,beta/gamma^3)`.
Its 344-node graph uses that exact identity. Its tick-0 head has only a waiting
action, so its root test is a value test; the earlier two heads establish the
nontrivial action choices. This simplification and its size bounds do not apply
to arbitrary multi-hour laws or horizons.

## Native arithmetic and complete comparison

Each node has its own positive integer scale `S_i`, storing `I_i=S_i*v_i`.
For an affine node, choosing the least common multiple of the bias denominator
and all denominators of `w_ij/S_j` makes every bias and coefficient integer.
ReLU preserves the scale. The generated forward computation uses checked i64
multiply/add, comparison and selection, with no division or coefficient rounding.
This is exact arithmetic for the declared rational law; it is not a claim of
bitwise identity with a separate Q32 implementation on arbitrary inputs.

Inputs are exact `alpha=A/15,beta=B/15`, with `-135 <= A <= B <= 135`.
An exact signed interval calculation on the enclosing square bounds every
coefficient, product and emitted partial sum before compilation. It is more
precise than treating every summand as an independent absolute-value maximum;
it still does not assume correlations between separate nodes.

| HIA head | Nodes | ReLU | Continuous regions | Maximum absolute intermediate bound |
| --- | ---: | ---: | ---: | ---: |
| `wsp18_global` | 341 | 86 | 430 | 1,377,997,128 |
| `wsp18_second` | 66 | 16 | 42 | 13,381,200 |
| `wsp18_eight` | 344 | 86 | 430 | 5,757,088,851,000 |

All bounds are strictly below `2^63`. The action comparison converts its scores
to a common exact integer scale. Ties retain the declared order Wait, Call, Put.
The actual machine returns every intermediate node, the selected action and its
score. Five malformed-input cases per head check exact input/output extents,
reversed thresholds and both domain boundaries; each returns refusal without
changing the output buffer.

`regions.py` builds its comparison circuit from enumerated terminal payments
and nonanticipative actions. It does not call the normalized-threshold or prefix
recurrence. Starting from the closed triangular domain, it splits each convex
polygon along each ReLU zero line, with exact Fraction vertices and area
conservation. On every positive-area region, the compared output coefficients
are identical. Each refinement covers area 162; continuity extends the equality
to all edges and vertices. The complete region tables are saved, not replaced
by a sampling summary. The current script also checks positive domain, initial
input-node identity and parent ordering.

The machine verifier separately binds the canonical rational graph, canonical
integer plan, HIA source and actual shared ELF hashes. It compares all native
node outputs with an integer evaluator, then checks final scores against the
independent oracle's canonical CSV digests. The successful-output digest in each
head also includes the explicitly recorded root or carried-prefix calls after
the exhaustive lattice, where applicable.

## Query precision planning, separate from the machine run

`scale_planning.py` repeats the exact integer-scale and signed-interval
calculation for denominators 15, 240, 2400 and 160000 on these same three graphs.
All twelve static plans fit i64 on the declared enclosing input square. The
largest bound across the three graphs is:

| Denominator q | Largest intermediate bound | Magnitude bits | Discount-series query-regret ceiling |
| --- | ---: | ---: | ---: |
| 15 | 5,757,088,851,000 | 43 | 16/15 |
| 240 | 5,757,088,851,000 | 43 | 1/15 |
| 2400 | 28,785,444,255,000 | 45 | 1/150 |
| 160000 | 239,878,702,125,000 | 48 | 1/10000 |

These are static arithmetic bounds, not additional machine executions. Only
q=15 has the exhaustive HIA evidence above. The independent quantization proof
assumes that the true settled prefix remains exact and only a normalized policy
query is rounded monotonically to its nearest grid value. Its root-unit
finite-horizon regret bound is `sum_t gamma^t/q <= 16/q`; a budget reset must not
reset that discount factor. A margin certificate can reduce this bound on
individual queries. The proof and a legal non-grid loss counterexample are
[pinned separately](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/26d5c53474cc89387f905f8fb8ed4d31947ab622/qualification/wsp_semantic_20261214/theory/THRESHOLD_QUANTIZATION.zh-CN.md).

No general non-grid wrapper has been executed here. In particular, feeding
rounded thresholds back into the settled prefix would need another error
analysis. The discount-series ceiling does not turn these fixed two/eight-tick
graphs into an indefinite-horizon controller or identify an unknown market law.
The complete static table is `query_scale_planning.json` (SHA256
`c31b8b613c4be674644c86c3589f395661044bd46226c0d8342ac1a1664d51ce`).

## Reproduce from source

Requirements are Python 3 with its standard library, Linux x86_64 with the GNU
ABI, a system linker/C driver, and the pinned Hepta source checkout. The compiler
emits the numerical machine object directly. The C driver only links that object;
there is no C, Rust, LLVM or Python numerical fallback in the native function.
The 65 compiler source blobs are checked before import using the existing
`crates/hepta-weight-neuron/hia/compiler_inputs.json` manifest.

From the runtime repository root:

```sh
git clone https://github.com/TrillionniumFoundation/Hepta.git /tmp/wsp18-hepta
git -C /tmp/wsp18-hepta checkout --detach 4eb5d1242f49745f5bceb2134e2db5f189952478
python3 -B examples/wsp18/global_reset/reproduce.py \
  --compiler /tmp/wsp18-hepta \
  --pins crates/hepta-weight-neuron/hia/compiler_inputs.json \
  --output /tmp/wsp18-global-replay
```

The included `oracle.json` has SHA256
`6305cc6fece7ac2cf7e5197cb97b21e3031c4249979471a406853426b3cc15b8`.
`reproduce.py` reconstructs each rational DAG from that artifact's exact positive
scales, independently recomputes integer scales and signed bounds, verifies the
continuous regions, emits HIA, builds the machine object and runs the complete
lattice. The protocol requires the generated HIA and object hashes to match the
recorded fixture. The linked ELF may vary with the linker; the new build record
binds the actual ELF used in each execution. In the recorded second complete
reproduction, all three linked ELF hashes also matched the first build exactly.

The `evidence/*.build.json` records deliberately describe the compiler's emission
stage as not yet executed. `evidence/verification.json` is the later execution
record that qualifies these three functions for this fixture. It does not
upgrade the compiler's general language-soundness or memory-safety claims.
Foreign callers must provide live, correctly sized and exclusively mutable
buffers as required by the pinned synchronous ABI.

## Remaining real-data boundary

The actual checkpoint route still solves the frozen independent four-tick,
two-right episodes described in `docs/weight-runtime/NEURON_NATIVE.md`.
This fixture is not wired into that real-data selector. The existing read-only B
coverage diagnostic found only 37 of 68 truly adjacent hourly boundaries with
both input and settlement at the nominal delay, plus a separate gap of 50 hours.
No cross-hour conditional law has been inferred from these availability counts.

Real use needs an explicitly fitted boundary joint law, consistent clock/reset
state, observable or believed settlement history, treatment of missing cash,
and a frozen economic acceptance protocol. Replicating the old hourly law or
clearing utility state at a reset would not supply those missing objects.
All files in this fixture are synthetic mathematics, code, or its execution
evidence; they contain no private market rows or checkpoint parameters.
