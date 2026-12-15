# WSP20 · A one-dimensional robust Bellman bound in HIA

This example computes an upper bound for the joint empirical NDU game. Each conditional distribution allows a specified fraction of its mass to be replaced adversarially on the same event support. A pointwise zero upper bound at the full interval certifies that the wait policy is optimal there, given that waiting forever yields zero. A positive upper bound is inconclusive. The grid's maximizing action explains the relaxed bound. It does not define a deployable policy.

## Reproduce

Use GNU/Linux x86-64, Make, a C++17 compiler, Python 3.11+, NumPy and a trusted [Hepta checkout](https://github.com/TrillionniumFoundation/Hepta/tree/4eb5d1242f49745f5bceb2134e2db5f189952478). The archived run also needs SciPy, the pinned R20 utility directory and the R13 sample. Run from this directory.

```sh
make test HEPTA_SRC=/path/to/Hepta
OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 python3 -B replay_bound.py "$UTILITY" "$SAMPLE" 64
make replay HEPTA_SRC=/path/to/Hepta UTILITY="$UTILITY" SAMPLE="$SAMPLE"
```

The first command requires no archive. The second solves all forty layers in one HIA call at 64 subdivisions and 16,500 millionths of contamination. The last checks the full sweep against the committed aggregate record. Omitting grid selectors runs all eight pinned cases. No events, private tables or machine binaries are distributed.

## Kernel boundary

The host prepares 36 groups of joint events using the frozen empirical law. It keeps all 1,804 event records, clips the two payments to ±8 and rounds each upward in units of 2⁻²⁴. It then invokes the direct HIA machine object. For large grids the caller schedules consecutive slabs from the end of the day backwards. No expected values, interpolation factors, selected actions or precomputed transition indices are host inputs.

`w20_thin` validates the complete packet before writing. It initializes the terminal table, loops over time, observation state, remaining rights and threshold, evaluates every valid action from its successor events, applies contamination, selects the best bound and publishes the boundary for the preceding layer. Slots are numbered 0 to 39. The next rights count resets to two after every fourth slot. Otherwise a Call or Put consumes one right. An absent input or empty budget permits WAIT and STOP alone.

The direct object links without the C++ oracle. The build checks source, machine-text and ELF hashes and rejects fallback emission. The Python caller owns buffer lifetimes. All buffers are disjoint, contiguous little-endian signed 64-bit words. Each buffer expands into an address and a byte length, up to 1 MiB. The ABI order is

| Argument | Meaning |
|---|---|
| law | 37 cumulative counts starting at zero, then triples of successor id, Call payment and Put payment. Each group has 1–305 events. |
| tail | Mutable value boundary indexed by state, rights and threshold. Terminal when end is 40. On return it holds the table at start. |
| waits, calls, puts | Three mutable action tables. An unavailable exercise has the sentinel −10 × 2²⁴. |
| values, choices | Best upper bound and the first maximizing code. Tie order is STOP 0, WAIT 1, Call 2, Put 3. |
| start, end, grid, epsilon | Four signed 64-bit scalars. Time range [start,end), grid a power of two from 2 to 4096, epsilon in [0,1000000]. |

The five output tables have shape `(end-start, 9, 3, grid+1)`. HIA rejects invalid layout, offsets, counts, rewards, successor ids or incoming value ranges with code 65535. Native ABI errors occupy the high 32 bits of the return. A nonterminal incoming boundary must be the preceding call's result. Range checks alone do not authenticate its history. The driver keeps it private and validates publication on every slab.

## Directed arithmetic

Write K = 4 × 2²⁴ and z for the lower threshold. The terminal bound and STOP value are max(0,z). For payment r let D = 16(z−r). If D ≥ 15K, the event value in sixteenth units is 16z. For D ≤ −15K the continuation uses the leftmost grid value. Otherwise find adjacent thresholds w and w′ with 15w ≤ D < 15w′. For a successor table H, set a = 15w and y = 15H(w). The upper continuation in scaled units is

```text
min(15 H(w′), D + ceil((15K − D) (y − a) / (15K − a)))
```

The secant from w to K majorizes the convex lower clipping function at the intermediate threshold. Monotonicity supplies the second bound H(w′). The event value is min(16K, 16r + upper continuation). A payment outside ±8 cannot change a saturated utility for any feasible continuation.

With m events, event sum S, minimum M, and E = 10⁶, the action bound is

```text
ceil(((E − epsilon) S + epsilon m M) / (16 m E))
```

Signed division truncates toward zero. HIA adds one only for a strictly positive remainder. The chord numerator with its positive rounding offset is bounded by (30K)² + 30K − 1. The mixed numerator is bounded in magnitude by 16K × 305 × 10⁶. Both fit signed 64-bit arithmetic.

## Independent checks

The standalone `reference.cpp` oracle uses an independent value boundary, signed 128-bit intermediates, the equivalent chord y + ceil((D−a)(15K−y)/(15K−a)) and a penalty subtracted from the uncontaminated sum. It compares five words per cell, including unavailable action sentinels. The archived `thin.cpp` separately checks the full-interval values for all times, states, budgets and actions. `reduced.json` checks the aggregate results. Its lower witnesses are checked by the archived host routine. The HIA solver computes only the upper relaxation.

Synthetic tests include a rational reference, negative directed division, terminal tie behavior, maximum group size, a near-maximum chord product, split versus one-call tables, corrupt interior outputs, malformed inputs and buffer alias rejection. Each table digest covers decreasing time, then WAIT, Call, Put, value and maximizing code per layer. Within each array the threshold varies fastest.

## Archived results

All 19,276,480 valid action bounds, 8,821,440 maximizing codes and 8,821,440 value entries matched the independent implementation. Counting masked actions, 44,107,200 words were compared. The separate 64-grid run reproduced the table digest exactly. All figures below are integer ticks. “Root” is the best action bound across initial states at the full interval with two rights. The 64-grid maximum exercise values by within-hour slot are −80,962, −1,222,831, −29,423 and −4,042,102.

| Grid | Contamination in millionths | Max WAIT | Max exercise | Root | HIA calls |
|---:|---:|---:|---:|---:|---:|
| 32 | 20,000 | 47,634 | 249,003 | 30,753 | 1 |
| 64 | 16,500 | 0 | −29,423 | 0 | 1 |
| 128 | 15,500 | 0 | −18,994 | 0 | 2 |
| 256 | 15,100 | 0 | −1,641 | 0 | 3 |
| 512 | 15,000 | 0 | −2,925 | 0 | 5 |
| 1024 | 14,900 | 230 | 1,485 | 1,485 | 10 |
| 2048 | 14,800 | 1,298 | 6,623 | 6,623 | 20 |
| 4096 | 14,900 | 0 | −2,403 | 0 | 40 |

The 1024 and 4096 grids use the same contamination level. Refining the grid closes this upper certificate at 1.49% for this finite empirical game. The number is a conditional mass budget specific to this empirical law. Market drift and statistical uncertainty require separate estimates.
