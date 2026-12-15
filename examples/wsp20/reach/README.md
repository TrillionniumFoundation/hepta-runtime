# WSP20 · Is a PRICE-only proposal capable of activating the requested direction?

This offline preflight asks whether Call or Put can strictly beat WAIT at any supplied state and rights count if PRICE logits can vary arbitrarily. Calibration, spread, fee, slot timing, continuation values and the v8 policy remain fixed. The result can save an edit or training run whose stated success condition is impossible. It says nothing about improvements to likelihood, representation quality, calibration or the realized value of trades.

## Observations

The archived calibration with a 0.1 bp fee gives an outward upper bound of **−0.055369295 bp** for Call even at zero spread and no continuation penalty, allowing for residual probability mass. This certificate applies to nonnegative spreads with continuation nondecreasing in remaining rights. The recorded continuation table satisfies those conditions. The actual proposal decision uses the supplied rows individually.

| Observations | States | State and rights pairs | Largest Call upper | Call strictly possible against WAIT | Largest Put upper | Put strictly possible against WAIT |
|---|---:|---:|---:|---:|---:|---:|
| UTC Dec 14, 2026, Y W X Z A | 121 | 242 | −0.113556111 | 0 | 0.189923530 | 228 |
| R13 T A Y W X Z | 1,634 | 3,268 | −0.111455783 | 0 | 0.192023858 | 3,040 |

Both endpoints of each interval agreed on its sign. The exact rational oracle agreed on all 7,020 directional comparisons. The largest observed endpoint error was below 3.94 × 10⁻⁸ bp. Each pair counts a distinct observation and rights count, with overlapping clocks and repeated market times. A positive supremum against WAIT leaves open the competition with the other direction, whether the network can realize the logits, and whether the resulting trade has value.

## When to skip a proposal

```python
from gate import dispatch

status, candidate = dispatch(
    make_offline_candidate, calibration, rows,
    scope="price_logits_only", goal="call",
)
```

Supply `calibration` with keys `M`, `beta`, `alpha`, `V`. Each row contains an integer slot within the hour from 0 to 3 and the decision spread before fees in bp. The default fee is exactly 1/10 bp. The caller certifies that every other input stays fixed across the proposed changes. Restrict the request to the same population as the supplied rows.

| Goal | Required outcome to avoid pruning |
|---|---|
| call | Call has a strictly positive upper bound somewhere |
| put | Put has a strictly positive upper bound somewhere |
| both | Each direction has a strictly positive upper bound somewhere, possibly in different rows |
| either | At least one direction has a strictly positive upper bound somewhere |

The default scope and goal are unrelated. `dispatch` bypasses the screen for them, mixed objectives and unspecified proposal types. In the two measured cohorts, the mock callbacks for Call and both were skipped. Those for Put, either, likelihood and a non-logit scope ran. The dispatcher returns `prune` and no candidate only on a certificate. It passes other candidates through with `review`, `out_of_scope` or `unverified` for malformed inputs. Direct `screen` rejects malformed inputs with an exception. There is no live trainer, broker or model write.

## Bound and arithmetic

Let B be the seven nonnegative base masses, a the softmax weight and p any seven-way softmax distribution. Put x = spread + fee − (15/16)V[slot,b−1] and y = (15/16)V[slot,b]. For action sign s define uᵢ = clip(sMᵢ−x, −4, 4). The exact supremum over logits is

```text
max advantage = B · u + a max(u) − y
```

This follows because p · u is a convex combination and finite logits can approach any vertex. Ties go to WAIT. For nondecreasing continuation and nonnegative spread, increasing the clipped argument by the previous continuation can raise each uᵢ by at most that continuation. The subtraction of y cancels this increase except for at most 4|sum(B)+a−1|. HIA adds an outward bound on this residual to the zero-spread, zero-continuation supremum. For nonmonotonic input tables use only the per-row result.

The host encodes finite floats at their exact binary values or accepts exact fractions. Each value becomes floor and ceiling in units of 1/Q with Q = 2²⁹. HIA computes the discounted intervals, clips each of the seven signed levels, chooses product endpoints by sign, and rounds the signed sums outward. The error of either endpoint of a per-row advantage is bounded by 41/Q bp. Each mass contributes at most 4/Q, the input cost uncertainty is at most 4/Q, the optional capped peak adds 1/Q, wait contributes 2/Q and final rounding contributes 1/Q. Total mass is checked within 9/Q of one. The largest probability-weighted sum in absolute value is at most 4Q(Q+9). All products fit signed 64 bits. The comparison models exact v8 arithmetic with the stated rounding envelope. Extra runtime perturbations would need their own bound.

For a diagnostic ratio cap R ≥ 1 on the largest and smallest softmax probabilities, HIA tries each split of the sorted levels. The lower weights are one and the top i weights are R, then the weights are normalized. For a fixed ratio bound the expectation is linear fractional on the weight box and an optimum occurs at a vertex. Sorting maximizes each fixed-count assignment. Cap zero requests the unrestricted simplex. **Capped diagnostics never prune.** On Dec 14 the additional nine ratio checks reproduce the frozen feasible-row counts and bound the shared TV repairs from below.

## Necessary calibration changes

At fixed a and total base mass, transferring TV distance t can increase any one direction's score by at most 8t. Thus the largest nonnegative shortfall divided by eight gives a lower bound on the mass movement needed to open both directions. For 0 < x < 2 write L for the central three base masses and D for B dotted with the zero-cost clipped levels. The smaller directional supremum is C − Lx − |D|, where C = a max(u) − y. This uses the corresponding capped peak when requested.

If C ≥ 0 and r = L − C/x > 0, a repair needs to move at least r out of the center. Moving t total with a net central reduction h ≥ r can change D by at most 8t − 2h. Combining this with |D′| ≤ C − (L − h)x yields t ≥ max(r,(|D|+2r)/8). HIA rounds the lower bound down using interval endpoints. Outside this case it keeps the generic shortfall bound. For proportional scaling of the base masses with total T fixed, define d = (|D|+Lx)/sum(B). The alpha infimum is (dT+y)/(max(u)+d) in the supported geometry. HIA returns a downward bound where this expression is valid.

For all 242 Dec 14 pairs, the largest necessary TV floor was **0.367053756** and the proportional-alpha floor was **0.119086532**. These are constraints on two different repair families. Neither is a recommendation to apply a calibration update. Six historical pairs were outside the proportional-alpha calculation. The generic score test still covered them.

## Interface and reproduction

The verifier uses the same Linux x86-64 [Hepta compiler](https://github.com/TrillionniumFoundation/Hepta/tree/4eb5d1242f49745f5bceb2134e2db5f189952478) as the neighboring examples, Make, GNU C++, Python 3.11+ and NumPy. Archived replay also requires SciPy. Use the pinned R20 sources, R13 sample and private UTC day directory.

```sh
make test HEPTA_SRC=/path/to/Hepta
make replay HEPTA_SRC=/path/to/Hepta R20=/path/to/r20 \
    SAMPLE=/path/to/R13/control/sample.npz DAYDIR=/path/to/ticks/2026/11/14
```

The BI5 reader computes its ordinary panel. The screen receives only slot ids and observed costs. Neither logits nor future payments enter the bound. The historical input reader loads just the profile, indices and costs. Replay checks archive and hourly commitments, independently evaluates rational extrema and compares the Dec 14 summaries to `reopen/reach.json` and `reopen/odds.json`.

Native `w20_reach` takes three disjoint pointer and byte-count pairs followed by three signed 64-bit scalars. Buffer words are little-endian i64. Status 0 means valid output, 65535 marks rejection before any write, and native ABI errors occupy the high 32 bits.

| Field | Layout |
|---|---|
| policy | 21 floor/ceiling pairs for seven B values, a, fee and row-major 4×3 raw V, followed by the seven exact integer levels −13, −6, −2, 0, 2, 6, 13 |
| states | 1–8192 triples of slot, spread floor, spread ceiling. Spreads and fees in [0,8], V in [0,4] |
| result | Four-word header and 1 + 2N seven-word rows. Header gives the conditional universal Call and Put upper bounds, impossible direction bits 1 and 2, and code 0 review, 1 prune or 2 bypass |
| row | Call lower and upper, Put lower and upper, TV floor, alpha floor or −1, and C upper. The first row uses zero spread and zero continuation. The remaining rows alternate one and two rights |
| scope, goal, odds | 0 other or 1 logits-only. Goal is 0 other, 1 Call, 2 Put, 3 both, 4 either. Odds range from 0 through 65,536 |

The integer reachability kernel executes directly in HIA. The compiler checks source, object and machine-code hashes and rejects fallback. The Python oracle is only a test dependency.
